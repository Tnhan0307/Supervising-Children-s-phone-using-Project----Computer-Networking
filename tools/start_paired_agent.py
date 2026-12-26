"""Finish an existing enrollment, then start the installed Service and visible Tray."""

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import UUID, uuid4

from agent.config import AgentConfig, DEFAULT_DATA_DIR
from agent.crypto import LocalSecretBox, PolicyKeyRing, PolicyVerifier
from agent.ipc import NamedPipeServer
from agent.offline import LocalStateStore
from agent.service import ENROLL_HANDOFF_ENTROPY, SERVICE_NAME, install_service, load_device_secrets
from agent.transport import HttpDeviceTransport
from agent.windows import WindowsDPAPIProtector, WindowsDnsConfigManager, WindowsSessionMonitor, is_process_admin
from dashboard.pipe_client import TrayClient, WindowsPipeChannel
from shared.models import IPCRequest

ROOT = Path(__file__).resolve().parents[1]


async def refresh_pairing(config, store, protector):
    device_id = UUID(json.loads(config.device_public_path.read_text(encoding='utf-8'))['device_id'])
    saved = load_device_secrets(store, protector)
    if not saved['refresh_token']:
        raise RuntimeError('Thieu dang ky thiet bi. Can ghep ma tu trang Thiet bi truoc.')
    transport = HttpDeviceTransport(config, store=store, secret_box=LocalSecretBox(protector),
        device_id=device_id, access_token=saved['access_token'], refresh_token=saved['refresh_token'])
    credentials = await transport.refresh_tokens()
    if credentials.hmac_key is None or credentials.policy_key_version is None:
        raise RuntimeError('Server chua cap khoa policy. Dung va mo lai Chay-that.cmd, sau do chay lai Bat-Agent.cmd.')
    keyring = PolicyKeyRing()
    keyring.set_key(credentials.policy_key_version, credentials.hmac_key.get_secret_value())
    signed = await transport.fetch_policy(credentials.device_id)
    policy = PolicyVerifier(keyring).verify(signed, credentials.device_id, credentials.child_id)
    return credentials.policy_key_version, policy


def stop_service_and_restore(config):
    import win32service
    import win32serviceutil
    try:
        if win32serviceutil.QueryServiceStatus(SERVICE_NAME)[1] != win32service.SERVICE_STOPPED:
            win32serviceutil.StopService(SERVICE_NAME)
            win32serviceutil.WaitForServiceStatus(SERVICE_NAME, win32service.SERVICE_STOPPED, 30)
    except win32service.error as error:
        if error.winerror not in {1060, 1062}:
            raise
    WindowsDnsConfigManager(config.dns_snapshot_path).rollback_dns_config()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--stop', action='store_true')
    args = parser.parse_args()
    if not is_process_admin():
        raise RuntimeError('Nhan chuot phai vao file .cmd va chon Run as administrator.')
    data_dir = Path(os.environ.get('OGK_AGENT_DATA_DIR', str(DEFAULT_DATA_DIR)))
    if args.stop:
        config = AgentConfig(data_dir=data_dir)
        stop_service_and_restore(config)
        print('Da dung Service va khoi phuc DNS.')
        return
    raw = json.loads((ROOT / 'work/live/connection.json').read_text(encoding='utf-8'))
    connection = {key: raw[key] for key in ('OGK_PUBLIC_ORIGIN', 'OGK_SERVER_CERT_SHA256')}
    config = AgentConfig.from_env({**connection, 'OGK_AGENT_DATA_DIR': str(data_dir)}, require_pin=True)
    if not config.device_public_path.is_file():
        raise RuntimeError('Chua ghep thiet bi. Can enroll bang ma tren trang Thiet bi truoc.')
    import win32service
    import win32serviceutil
    try:
        if win32serviceutil.QueryServiceStatus(SERVICE_NAME)[1] == win32service.SERVICE_RUNNING:
            print('Service dang chay. Giu Tray mo; khong can bat them lan nua.')
            return
    except win32service.error as error:
        if error.winerror != 1060:
            raise
        install_service(config)
    store = LocalStateStore(config.db_path)
    store.init_schema()
    config_path = data_dir / 'connection.json'
    existing = json.loads(config_path.read_text(encoding='utf-8')) if config_path.exists() else {}
    if not existing.get('OGK_POLICY_KEY_VERSION'):
        print('[1/3] Kiem tra dang ky va chu ky policy...', flush=True)
        protector = WindowsDPAPIProtector(local_machine=True, entropy=ENROLL_HANDOFF_ENTROPY)
        version, _ = asyncio.run(refresh_pairing(config, store, protector))
        connection['OGK_POLICY_KEY_VERSION'] = version
        temp = config_path.with_suffix('.tmp')
        temp.write_text(json.dumps(connection, indent=2) + '\n', encoding='utf-8')
        temp.replace(config_path)
    elif any(existing.get(key) != value for key, value in connection.items()):
        raise RuntimeError('Server/pin da thay doi. Can ghep lai thiet bi voi server moi.')
    session_id = WindowsSessionMonitor().get_active_console_session_id()
    if session_id is None:
        raise RuntimeError('Can dang nhap Windows de hien Tray.')
    device_id = UUID(json.loads(config.device_public_path.read_text(encoding='utf-8'))['device_id'])
    pipe = NamedPipeServer.pipe_name(device_id, session_id)
    executable = Path(sys.executable).with_name('pythonservice.exe')
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    print('[2/3] Mo Tray va Windows Service...', flush=True)
    tray = subprocess.Popen([sys.executable, '-B', '-m', 'dashboard.tray', '--show',
        '--pipe', pipe, '--service-executable', str(executable), '--service-sha256', digest,
        '--dashboard-url', 'http://localhost:8766/child'], cwd=ROOT, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        win32serviceutil.StartService(SERVICE_NAME)
        win32serviceutil.WaitForServiceStatus(SERVICE_NAME, win32service.SERVICE_RUNNING, 15)
        client = TrayClient(WindowsPipeChannel(pipe, executable, digest))
        print('[3/3] Cho Agent nhan policy va mo DNS listener...', flush=True)
        deadline = time.monotonic() + 40
        last_error = 'Dang cho policy'
        while time.monotonic() < deadline:
            if tray.poll() is not None or win32serviceutil.QueryServiceStatus(SERVICE_NAME)[1] != win32service.SERVICE_RUNNING:
                raise RuntimeError('Tray hoac Service da dung. Kiem tra thong bao Tray va Event Viewer.')
            try:
                status = asyncio.run(client.call(IPCRequest(request_id=uuid4(), method='status'))).result
                if status.policy_id is not None and status.agent_state in {'ready', 'locked'}:
                    import dns.message
                    import dns.query
                    import dns.rcode
                    response = dns.query.udp(dns.message.make_query('example.com', 'A'), '127.0.0.1', timeout=3)
                    if response.rcode() in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
                        print('Agent san sang. Giu Tray mo de nhan luat va gui bao cao.')
                        print('Dung/tra DNS ve cu: mo Tat-Agent.cmd bang Run as administrator.')
                        return
            except Exception as error:
                last_error = str(error)
            time.sleep(1)
        raise RuntimeError('Agent chua san sang sau 40 giay: ' + last_error)
    except BaseException:
        tray.terminate()
        stop_service_and_restore(config)
        raise


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('Khong bat duoc Agent: ' + str(error))
        raise SystemExit(1)
