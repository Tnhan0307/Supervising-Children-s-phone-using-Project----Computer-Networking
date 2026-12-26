import asyncio
import ssl
from uuid import uuid4

import httpx
import pytest
import uvicorn
import dns.message
import dns.query
import dns.rcode

from agent.config import AgentConfig
from agent.crypto import LocalSecretBox
from agent.dns import FilteringDNS
from agent.ipc import write_device_public_file
from agent.offline import LocalStateStore
from agent.windows import LocalDnsProxyController
from tools.start_paired_agent import refresh_pairing

from tools.run_live import LocalServer, create_local_web, open_listener, prepare_live, serve_local_servers


def test_http_login_cookie_and_csrf_with_verified_agent_https(tmp_path):
    async def flow():
        tls, web = open_listener(0), open_listener(0)
        tls_port, web_port = tls.getsockname()[1], web.getsockname()[1]
        tls_app, settings, connection, cert, key = prepare_live(tmp_path, tls_port)
        web_app = create_local_web(settings, tmp_path, web_port)
        servers = [
            LocalServer(uvicorn.Config(tls_app, ssl_certfile=str(cert), ssl_keyfile=str(key),
                                     log_level='error', access_log=False)),
            LocalServer(uvicorn.Config(web_app, log_level='error', access_log=False)),
        ]
        task = asyncio.create_task(serve_local_servers(servers, [tls, web]))
        try:
            for _ in range(300):
                if all(server.started for server in servers):
                    break
                if task.done():
                    await task
                await asyncio.sleep(0.01)
            assert all(server.started for server in servers)
            origin = f'http://localhost:{web_port}'
            async with httpx.AsyncClient(base_url=origin, trust_env=False) as client:
                assert (await client.get('/login')).status_code == 200
                response = await client.post('/api/v1/auth/login', json={
                    'username': settings['username'], 'password': settings['password']},
                    headers={'Origin': origin, 'Idempotency-Key': str(uuid4())})
                assert response.status_code == 200
                assert 'secure' not in response.headers['set-cookie'].lower()
                assert (await client.get('/api/v1/auth/session')).status_code == 200
                csrf = response.json()['csrf_token']
                children = (await client.get('/api/v1/children')).json()['items']
                child = children[0]['child_id']
                path = f'/api/v1/children/{child}/enrollment-codes'
                headers = {'Origin': origin, 'Idempotency-Key': str(uuid4()), 'X-CSRF-Token': csrf}
                issued = await client.post(path, headers=headers)
                assert issued.status_code == 200
                code = issued.json()['code']
                view = (await client.get(f'/api/v1/children/{child}/policy')).json()
                policy = view['policy']
                policy['domain_rules'] = [{'domain': 'facebook.com', 'include_subdomains': True,
                    'action': 'block', 'reason': 'Test policy', 'set_by': response.json()['principal']['actor_id']}]
                saved_policy = await client.put(f'/api/v1/children/{child}/policy', json=policy,
                    headers={**headers, 'Idempotency-Key': str(uuid4()), 'If-Match': str(view['version'])})
                assert saved_policy.status_code == 200
                headers.update(Origin='http://untrusted.example', **{'Idempotency-Key': str(uuid4())})
                assert (await client.post(path, headers=headers)).status_code == 403
            async with httpx.AsyncClient(verify=ssl.create_default_context(cafile=str(cert)), trust_env=False) as client:
                assert (await client.get(connection['OGK_PUBLIC_ORIGIN'] + '/healthz')).status_code == 200
                enrolled = await client.post(connection['OGK_PUBLIC_ORIGIN'] + '/api/v1/enroll',
                    json={'code': code, 'fingerprint_sha256': 'a' * 64, 'display_name': 'Test Windows'},
                    headers={'Idempotency-Key': str(uuid4())})
                assert enrolled.status_code == 200
                credentials = enrolled.json()

            # Test-only secret wrapper; this is not a Windows DPAPI/Service acceptance test.
            class Protector:
                def protect(self, data):
                    return b'fixture:' + data
                def unprotect(self, data):
                    assert data.startswith(b'fixture:')
                    return data[8:]

            config = AgentConfig.from_env({**connection, 'OGK_AGENT_DATA_DIR': str(tmp_path / 'agent')}, require_pin=True)
            store = LocalStateStore(config.db_path)
            store.init_schema()
            protector = Protector()
            box = LocalSecretBox(protector)
            # Simulate the older enrollment that saved tokens but did not receive a policy key.
            for key_name in ('access_token', 'refresh_token', 'child_id'):
                store.save_encrypted_secret(key_name, credentials[key_name], box)
            from uuid import UUID
            write_device_public_file(config.device_public_path, UUID(credentials['device_id']))
            assert store.load_encrypted_secret('hmac_key', box) is None
            version, verified_policy = await refresh_pairing(config, store, protector)
            assert version == credentials['policy_key_version'] == 'v1'
            assert store.load_encrypted_secret('hmac_key', box) == credentials['hmac_key']
            assert store.load_encrypted_secret('policy_key_version', box) == version
            assert store.load_encrypted_secret('refresh_token', box) != credentials['refresh_token']
            proxy = LocalDnsProxyController(FilteringDNS(), bind_port=0)
            proxy.update_policy(verified_policy)
            proxy.start()
            try:
                for kind in ('A', 'AAAA', 'HTTPS'):
                    blocked = await asyncio.to_thread(dns.query.udp, dns.message.make_query('www.facebook.com', kind),
                        '127.0.0.1', port=proxy.udp_port, timeout=2)
                    assert blocked.rcode() == dns.rcode.NXDOMAIN
            finally:
                proxy.stop()
            async with httpx.AsyncClient(trust_env=False) as client:
                response = await client.get(f'http://127.0.0.1:{web_port}/login')
                assert response.status_code == 307
                assert response.headers['location'] == origin + '/login'
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)
            tls.close()
            web.close()
        assert all(server.should_exit for server in servers)
    asyncio.run(flow())
