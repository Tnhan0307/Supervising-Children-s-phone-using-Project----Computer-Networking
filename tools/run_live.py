"""Local browser UI over loopback HTTP; pinned HTTPS endpoint for the Agent."""

import argparse
import asyncio
import base64
from contextlib import closing, contextmanager
from datetime import timedelta
import ipaddress
import json
from pathlib import Path
import secrets
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select
import uvicorn
from fastapi import Request
from fastapi.responses import RedirectResponse

from server.app import create_app
from server.auth import AuthConfig, hash_password, verify_password
from server.database import ChildRow, ParentRow, PolicyRevisionRow, StorageCipher, create_database, utc_now
from server.migrations import run_migrations
from shared.models import Category, PolicyInput

ROOT = Path(__file__).resolve().parents[1]
LIVE_DIR = ROOT / 'work' / 'live'


class PortInUseError(RuntimeError):
    pass


def prepare_live(directory=LIVE_DIR, port=8443):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    settings_file = directory / 'server.json'
    if settings_file.exists():
        settings = json.loads(settings_file.read_text(encoding='utf-8'))
    else:
        settings = {'username': 'phuhuynh', 'password': secrets.token_urlsafe(12),
                    'storage_key': base64.b64encode(secrets.token_bytes(32)).decode(),
                    'digest_key': secrets.token_hex(32)}
        settings_file.write_text(json.dumps(settings, indent=2) + '\n', encoding='utf-8')
    cert_path, key_path = directory / 'localhost.pem', directory / 'localhost.key'
    if not cert_path.exists() or not key_path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'OpenGuard local demo')])
        now = utc_now()
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),
                    x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
                .sign(key, hashes.SHA256()))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    if cert.not_valid_after_utc <= utc_now():
        raise RuntimeError('Chung chi local da het han; can cap lai va cap nhat pin cho Agent.')
    origin = f'https://127.0.0.1:{port}'
    connection = {'OGK_PUBLIC_ORIGIN': origin,
                  'OGK_SERVER_CERT_SHA256': cert.fingerprint(hashes.SHA256()).hex()}
    (directory / 'connection.json').write_text(json.dumps(connection, indent=2) + '\n', encoding='utf-8')
    cipher = StorageCipher({'local': base64.b64decode(settings['storage_key'])}, 'local')
    database_url = f"sqlite:///{(directory / 'openguard.db').as_posix()}"
    engine, factory = create_database(database_url, cipher=cipher)
    try:
        run_migrations(engine)
        with factory.begin() as session:
            parent = session.scalar(select(ParentRow).where(ParentRow.username == settings['username']))
            if parent is None:
                parent = ParentRow(username=settings['username'], password_hash=hash_password(settings['password']))
                session.add(parent)
                session.flush()
                child = ChildRow(parent_id=parent.parent_id, display_name='Con', policy_version=1)
                session.add(child)
                session.flush()
                policy = PolicyInput(quota={'weekday_sec': 86400, 'weekend_sec': 86400},
                    schedule={'timezone': 'Asia/Ho_Chi_Minh', 'allowed': [[True] * 48 for _ in range(7)]},
                    app_rules=[], domain_rules=[],
                    category_rules=[{'category': c, 'action': 'allow'} for c in Category], safesearch=False)
                now = utc_now()
                session.add(PolicyRevisionRow(child_id=child.child_id, version=1,
                    timezone=policy.schedule.timezone, template=policy.model_dump(mode='json'),
                    created_by=parent.parent_id, effective_at=now, expires_at=now + timedelta(days=7)))
            elif not verify_password(settings['password'], parent.password_hash):
                raise RuntimeError('Mat khau trong server.json khong khop database; can dat lai tai khoan local.')
    finally:
        engine.dispose()
    app = create_app(database_url, cipher=cipher, auth_config=AuthConfig(
        digest_key=bytes.fromhex(settings['digest_key']), cookie_secure=True,
        allowed_origins={origin, f'https://localhost:{port}'}))
    return app, settings, connection, cert_path, key_path


def create_local_web(settings, directory=LIVE_DIR, port=8766):
    directory = Path(directory)
    origin = f'http://localhost:{port}'
    app = create_app(f"sqlite:///{(directory / 'openguard.db').as_posix()}",
        cipher=StorageCipher({'local': base64.b64decode(settings['storage_key'])}, 'local'),
        auth_config=AuthConfig(digest_key=bytes.fromhex(settings['digest_key']),
                              cookie_secure=False, allowed_origins={origin}))

    @app.middleware('http')
    async def use_localhost(request: Request, call_next):
        # Keep browser cookies on localhost, separate from Agent HTTPS at 127.0.0.1.
        if request.url.hostname != 'localhost':
            return RedirectResponse(origin + request.url.path +
                                    ('?' + request.url.query if request.url.query else ''), status_code=307)
        return await call_next(request)

    return app


class LocalServer(uvicorn.Server):
    @contextmanager
    def capture_signals(self):
        # asyncio.run owns Ctrl+C once for both listeners.
        yield


async def serve_local_servers(servers, listeners):
    tasks = [asyncio.create_task(server.serve(sockets=[listener]))
             for server, listener in zip(servers, listeners)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for server in servers:
            server.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)


def open_listener(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(('127.0.0.1', port))
        listener.listen(128)
        listener.setblocking(False)
        return listener
    except OSError as error:
        listener.close()
        if getattr(error, 'winerror', None) == 10048 or error.errno == 98:
            raise PortInUseError(f'Cong {port} dang duoc dung. Dung server cu bang Ctrl+C roi chay lai.') from None
        raise
    except BaseException:
        listener.close()
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=8443)
    parser.add_argument('--web-port', type=int, default=8766)
    args = parser.parse_args()
    with closing(open_listener(args.port)) as tls, closing(open_listener(args.web_port)) as web:
        tls_port, web_port = tls.getsockname()[1], web.getsockname()[1]
        app, settings, connection, cert, key = prepare_live(port=tls_port)
        web_app = create_local_web(settings, port=web_port)
        servers = [
            LocalServer(uvicorn.Config(app, host='127.0.0.1', port=tls_port,
                ssl_certfile=str(cert), ssl_keyfile=str(key), proxy_headers=False)),
            LocalServer(uvicorn.Config(web_app, host='127.0.0.1', port=web_port, proxy_headers=False)),
        ]
        print(f"\nMO WEB: http://localhost:{web_port}/login", flush=True)
        print(f"Tai khoan: {settings['username']}\nMat khau: {settings['password']}", flush=True)
        print('Tai khoan va du lieu duoc giu lai khi mo lai.', flush=True)
        print(f"Agent HTTPS: {connection['OGK_PUBLIC_ORIGIN']} (khong dung link nay de mo web).", flush=True)
        print('Ctrl+C de dung ca web va API.\n', flush=True)
        asyncio.run(serve_local_servers(servers, [tls, web]))


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nDa dung web.')
    except PortInUseError as error:
        print(str(error))
        raise SystemExit(1)
