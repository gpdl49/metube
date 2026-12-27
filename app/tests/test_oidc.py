import json
import runpy
import time
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from aiohttp import WSServerHandshakeError, web
from aiohttp.test_utils import TestClient, TestServer
from joserfc import jwt
from joserfc.jwk import generate_key

import main
import oidc_provider
from oidc_provider import Principal
from oidc_web import AuthenticatedSocketServer, OidcWeb

ISSUER = 'https://login.example.test'
PUBLIC_URL = 'https://media.example.test/metube'
PREFIX = '/metube/'
ORIGIN = 'https://media.example.test'
ROLE_CLAIM = 'urn:zitadel:iam:org:project:project:roles'
ENGINE = PREFIX + 'socket.io/?EIO=4&transport=polling'
SOCKET = PREFIX + 'socket.io/?EIO=4&transport=websocket'


def bearer(token='native-token'):
    return {'Authorization': 'Bearer ' + token}


@pytest.fixture
def configured(monkeypatch):
    values = {
        'OIDC_ENABLED': 'true', 'OIDC_ISSUER': ISSUER, 'OIDC_PUBLIC_URL': PUBLIC_URL,
        'OIDC_CLIENT_ID': 'web-client', 'OIDC_CLIENT_SECRET': 'web-secret',
        'OIDC_API_CLIENT_ID': 'introspector', 'OIDC_API_CLIENT_SECRET': 'api-secret',
        'OIDC_API_AUDIENCE': 'project', 'OIDC_REQUIRED_ROLE': 'reviewer',
        'OIDC_API_ALLOWED_CLIENT_IDS': 'ios-client, broker-client', 'URL_PREFIX': PREFIX,
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return main.Config().oidc_settings


def test_disabled_config_has_no_oidc_settings(monkeypatch):
    monkeypatch.setenv('OIDC_ENABLED', 'false')
    monkeypatch.setenv('OIDC_ISSUER', 'http://bad.invalid')
    assert not main.Config().OIDC_ENABLED
    assert main.Config().oidc_settings is None


@pytest.mark.parametrize(('key', 'value'), [
    ('OIDC_PUBLIC_URL', 'https://media.example.test/wrong'),
    ('OIDC_PUBLIC_URL', 'https://media.example.test/metube?external=true'),
    ('OIDC_ISSUER', 'http://login.example.test'),
    ('OIDC_API_CLIENT_SECRET', ''),
    ('OIDC_API_AUDIENCE', 'unexpected:scope'),
])
def test_enabled_config_fails_closed(configured, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    with pytest.raises(ValueError, match=key):
        main.Config()


class IdentityProvider:
    def __init__(self):
        self.key = generate_key('RSA', 2048, {'kid': 'test-key'})
        now = int(time.time())
        self.token_exp = now + 600
        self.claims = {
            'active': True, 'iss': ISSUER, 'sub': 'native-user', 'aud': ['project', 'ios-client'],
            'exp': self.token_exp, 'nbf': now - 1, 'token_type': 'Bearer', 'client_id': 'ios-client',
            ROLE_CLAIM: {'reviewer': {'org': 'company.example.test'}},
        }
        self.id_claims = {
            'iss': ISSUER, 'sub': 'web-user', 'aud': ['project', 'web-client'],
            'azp': 'web-client', 'iat': now - 1, 'exp': self.token_exp,
        }
        self.token_requests = []
        self.introspection_requests = []
        self.discovery_count = 0
        self.metadata_issuer = ISSUER
        self.fail_introspection = False

    def handle(self, request):
        if request.url.path == '/.well-known/openid-configuration':
            self.discovery_count += 1
            return httpx2.Response(200, json={
                'issuer': self.metadata_issuer, 'authorization_endpoint': ISSUER + '/authorize',
                'token_endpoint': ISSUER + '/token', 'introspection_endpoint': ISSUER + '/introspect',
                'jwks_uri': ISSUER + '/keys',
            })
        if request.url.path == '/keys':
            return httpx2.Response(200, json={'keys': [self.key.as_dict(private=False)]})
        form = parse_qs(request.content.decode())
        if request.url.path == '/token':
            assert request.headers['Authorization'] == 'Basic d2ViLWNsaWVudDp3ZWItc2VjcmV0'
            self.token_requests.append(form)
            assert form['redirect_uri'] == [PUBLIC_URL + '/auth/callback']
            token = jwt.encode({'alg': 'RS256', 'kid': self.key.kid}, self.id_claims, self.key)
            return httpx2.Response(200, json={
                'id_token': token, 'access_token': 'web-token', 'token_type': 'Bearer',
            })
        assert request.url.path == '/introspect'
        assert request.headers['Authorization'] == 'Basic aW50cm9zcGVjdG9yOmFwaS1zZWNyZXQ='
        assert form['token_type_hint'] == ['access_token']
        token = form['token'][0]
        self.introspection_requests.append(token)
        if self.fail_introspection:
            return httpx2.Response(502)
        if token == 'web-token':
            return httpx2.Response(200, json={
                **self.claims, 'sub': 'web-user', 'client_id': 'web-client',
            })
        if token == 'other-token':
            return httpx2.Response(200, json={**self.claims, 'sub': 'other-user'})
        if token in ('native-token', 'new-native-token'):
            return httpx2.Response(200, json=self.claims)
        return httpx2.Response(200, json={'active': False})


@pytest.fixture
async def site(configured, monkeypatch):
    provider = IdentityProvider()
    transport = httpx2.MockTransport(provider.handle)
    oauth_client = oidc_provider.AsyncOAuth2Client
    http_client = httpx2.AsyncClient
    monkeypatch.setattr(oidc_provider, 'AsyncOAuth2Client',
                        lambda *args, **kwargs: oauth_client(*args, transport=transport, **kwargs))
    monkeypatch.setattr(httpx2, 'AsyncClient',
                        lambda **kwargs: http_client(transport=transport, **kwargs))

    oidc = OidcWeb(configured, set())
    app = web.Application(middlewares=[oidc.middleware])
    sio = AuthenticatedSocketServer(async_mode='aiohttp', cors_allowed_origins=[ORIGIN])
    sio.attach(app, socketio_path=PREFIX + 'socket.io')
    oidc.setup(app, sio)
    connected = []

    @sio.event
    async def connect(sid, environ):
        connected.append(environ['aiohttp.request']['oidc_owner'])

    async def whoami(request):
        return web.json_response(request['oidc_owner'])

    app.router.add_get(PREFIX, whoami)
    app.router.add_get(PREFIX + 'data', whoami)
    app.router.add_post(PREFIX + 'data', whoami)
    async with TestClient(TestServer(app)) as client:
        yield client, oidc, sio, provider, connected
        await sio.shutdown()


async def start_login(client, oidc, provider):
    response = await client.get(PREFIX, allow_redirects=False)
    assert response.headers['Location'] == PREFIX + 'auth/login'
    response = await client.get(response.headers['Location'], allow_redirects=False)
    assert response.status == 302
    location = urlsplit(response.headers['Location'])
    assert location.netloc == 'login.example.test'
    query = parse_qs(location.query)
    assert query['code_challenge_method'] == ['S256']
    assert 'urn:zitadel:iam:org:project:id:project:aud' in query['scope'][0]
    assert 'urn:zitadel:iam:org:projects:roles' in query['scope'][0]
    provider.id_claims['nonce'] = query['nonce'][0]
    login_cookie = response.cookies[oidc.login_cookie]
    assert login_cookie['secure'] and login_cookie['httponly']
    assert login_cookie['samesite'] == 'Lax' and login_cookie['path'] == '/'
    assert response.headers['Referrer-Policy'] == 'no-referrer'
    return query, {'Cookie': f'{oidc.login_cookie}={login_cookie.value}'}


async def complete_login(client, query, login_headers):
    return await client.get(
        PREFIX + 'auth/callback', params={'state': query['state'][0], 'code': 'authorization-code'},
        headers=login_headers, allow_redirects=False,
    )


async def test_browser_login_logout_and_csrf(site):
    client, oidc, _, provider, _ = site
    query, login_headers = await start_login(client, oidc, provider)
    response = await complete_login(client, query, {})
    assert response.status == 400
    assert not provider.token_requests
    response = await complete_login(client, query, login_headers)
    assert response.status == 303
    assert response.headers['Location'] == PREFIX
    verifier = provider.token_requests[0]['code_verifier'][0]
    assert len(verifier) >= 43 and verifier != query['code_challenge'][0]
    cookie = response.cookies[oidc.session_cookie]
    assert cookie['secure'] and cookie['httponly'] and cookie['samesite'] == 'Lax'
    assert 'web-token' not in cookie.value
    headers = {'Cookie': f'{oidc.session_cookie}={cookie.value}', 'Origin': ORIGIN}

    response = await complete_login(client, query, login_headers)
    assert response.status == 400
    response = await client.get(PREFIX + 'data', headers=headers)
    assert await response.json() == [ISSUER, 'web-user']
    assert response.headers['Cache-Control'] == 'private, no-store'
    response = await client.get(PREFIX + 'data', headers={**headers, **bearer('invalid')})
    assert response.status == 401
    response = await client.post(PREFIX + 'data', headers={**headers, 'Origin': 'https://evil.example.test'})
    assert response.status == 403
    response = await client.post(PREFIX + 'auth/logout', headers=headers, allow_redirects=False)
    assert response.status == 303
    assert response.cookies[oidc.session_cookie]['max-age'] == '0'
    assert (await client.get(response.headers['Location'])).status == 200
    assert (await client.get(PREFIX + 'data', headers=headers)).status == 401


@pytest.mark.parametrize(('claim', 'value'), [
    ('nonce', 'someone-elses-nonce'), ('iss', 'https://other.example.test'),
    ('aud', ['project', 'other-client']), ('sub', 'different-user'), ('azp', 'other-client'),
])
async def test_browser_refuses_invalid_id_token(site, claim, value):
    client, oidc, _, provider, _ = site
    query, login_headers = await start_login(client, oidc, provider)
    provider.id_claims[claim] = value
    response = await complete_login(client, query, login_headers)
    assert response.status == 401
    assert oidc.session_cookie not in response.cookies


@pytest.mark.parametrize(('changes', 'status'), [
    ({'active': False}, 401),
    ({'iss': 'https://another.example.test'}, 401),
    ({'aud': ['project-suffix']}, 401),
    ({'sub': ''}, 401),
    ({'exp': 1}, 401),
    ({'nbf': 4102444800}, 401),
    ({'token_type': 'Refresh'}, 401),
    ({'client_id': 'wrong-client'}, 403),
    ({ROLE_CLAIM: {'reviewer': {}}}, 403),
    ({ROLE_CLAIM: {'viewer': {'org': 'company.example.test'}},
      'urn:zitadel:iam:org:project:other:roles': {'reviewer': {'org': 'company.example.test'}}}, 403),
])
async def test_access_denied_for_invalid_bearer_claims(site, changes, status):
    client, _, _, provider, _ = site
    provider.claims.update(changes)
    response = await client.get(PREFIX + 'data', headers=bearer())
    assert response.status == status
    if status == 401:
        assert response.headers['WWW-Authenticate'].startswith('Bearer ')


async def test_bearer_owner_and_provider_failure(site):
    client, _, _, provider, _ = site
    assert (await client.get(PREFIX + 'healthz')).status == 200
    assert provider.discovery_count == 0
    response = await client.get(PREFIX + 'data?access_token=native-token', headers={'X-Forwarded-User': 'forged'})
    assert response.status == 401
    response = await client.get(PREFIX + 'data', headers=bearer('opaque-id-token'))
    assert response.status == 401
    response = await client.get(PREFIX + 'data', headers=bearer())
    assert await response.json() == [ISSUER, 'native-user']
    provider.fail_introspection = True
    assert (await client.get(PREFIX + 'data', headers=bearer())).status == 503
    assert (await client.get(PREFIX + 'healthz')).status == 200
    assert provider.discovery_count == 1


async def test_discovery_issuer_is_checked(site):
    client, _, _, provider, _ = site
    provider.metadata_issuer = 'https://lie.example.test'
    assert (await client.get(PREFIX + 'data', headers=bearer())).status == 503
    assert not provider.introspection_requests


async def test_browser_login_refreshes_rotated_signing_keys(site):
    client, oidc, _, provider, _ = site
    query, headers = await start_login(client, oidc, provider)
    assert (await complete_login(client, query, headers)).status == 303
    provider.key = generate_key('RSA', 2048, {'kid': 'rotated-test-key'})
    query, headers = await start_login(client, oidc, provider)
    assert (await complete_login(client, query, headers)).status == 303


async def test_authentication_wired_into_main_app(configured, monkeypatch):
    native = runpy.run_path(main.__file__)
    app = native['app']
    # The auth boundary test doesn't need shared test-directory queue workers.
    app.on_startup.remove(native['_handle_stop_signals'])
    app.on_startup.remove(native['_download_queue_startup'])
    app.on_startup.remove(native['_subscription_loop_startup'])
    app.on_cleanup.remove(native['_shutdown_download_manager'])
    principal = Principal((ISSUER, 'native-user'), int(time.time()) + 60)
    introspect = AsyncMock(return_value=principal)
    monkeypatch.setattr(native['oidc'].provider, 'introspect', introspect)
    async with TestClient(TestServer(app)) as client:
        assert (await client.get(PREFIX + 'healthz')).status == 200
        for path in ('version', 'history', 'download/unowned', 'audio_download/unowned'):
            assert (await client.get(PREFIX + path)).status == 401
        assert (await client.post(PREFIX + 'add', json={})).status == 401
        assert (await client.get(ENGINE)).status == 401
        response = await client.get(PREFIX + 'version', headers=bearer())
        assert response.status == 200
        assert response.headers['Cache-Control'] == 'private, no-store'
        introspect.assert_awaited_once_with('native-token')


async def test_engineio_pins_polling_and_upgrade_to_original_credential(site):
    client, _, sio, _, connected = site
    assert (await client.get(ENGINE)).status == 401
    assert (await client.get(ENGINE + '&j=1', headers=bearer())).status == 400
    open_response = await client.get(ENGINE, headers=bearer())
    sid = json.loads((await open_response.text())[1:])['sid']
    polling = ENGINE + '&sid=' + sid
    assert (await client.post(polling, data='40')).status == 401
    assert (await client.post(polling, data='40', headers=bearer('other-token'))).status == 403
    assert (await client.post(polling, data='40', headers=bearer('new-native-token'))).status == 403
    assert (await client.post(polling, data='40', headers=bearer())).status == 200
    assert connected == [(ISSUER, 'native-user')]
    assert (await client.get(polling, headers=bearer())).status == 200
    with pytest.raises(WSServerHandshakeError) as exc:
        await client.ws_connect(SOCKET + '&sid=' + sid, headers=bearer('other-token'))
    assert exc.value.status == 403
    assert sid in sio.bindings
    assert (await client.post(polling, data='1', headers=bearer())).status == 200


async def test_websocket_closes_when_access_token_expires(site):
    client, _, _, provider, connected = site
    provider.claims['exp'] = int(time.time()) + 2
    async with client.ws_connect(SOCKET, headers=bearer()) as ws:
        assert (await ws.receive_str(timeout=3)).startswith('0')
        await ws.send_str('40')
        assert (await ws.receive_str(timeout=3)).startswith('40')
        assert connected == [(ISSUER, 'native-user')]
        assert await ws.receive_str(timeout=3) == '1'


async def test_browser_logout_disconnects_websocket(site):
    client, oidc, _, provider, _ = site
    query, headers = await start_login(client, oidc, provider)
    callback = await complete_login(client, query, headers)
    cookie = callback.cookies[oidc.session_cookie]
    headers = {'Cookie': f'{oidc.session_cookie}={cookie.value}', 'Origin': ORIGIN}
    async with client.ws_connect(SOCKET, headers=headers) as ws:
        assert (await ws.receive_str(timeout=3)).startswith('0')
        response = await client.post(PREFIX + 'auth/logout', headers=headers, allow_redirects=False)
        assert response.status == 303
        assert await ws.receive_str(timeout=3) == '1'
