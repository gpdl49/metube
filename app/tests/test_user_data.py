"""Exercise native data isolation through HTTP and a real Socket.IO transport."""

import json
import time
from pathlib import Path
from urllib.parse import quote

import pytest
from aiohttp import FormData, web
from aiohttp.test_utils import TestClient, TestServer

import main
import subscriptions
from oidc_provider import OidcSettings, Principal
from oidc_web import AuthenticatedSocketServer, OidcWeb
from user_data import owner_key
from ytdl import Download, DownloadQueue


ISSUER = 'https://issuer.example'
OWNERS = {
    'alice': (ISSUER, 'alice-subject'),
    'bob': (ISSUER, 'bob-subject'),
}
URL = 'https://example.com/video'
OTHER_URL = 'https://example.com/another-video'
ADD = {'url': URL, 'download_type': 'video', 'format': 'any', 'quality': 'best', 'auto_start': False}


@pytest.fixture
def native(monkeypatch, tmp_path):
    for attr in ('STATE_DIR', 'DOWNLOAD_DIR', 'AUDIO_DOWNLOAD_DIR'):
        path = tmp_path / attr
        path.mkdir()
        monkeypatch.setattr(main.config, attr, str(path))
    monkeypatch.setattr(main.config, 'TEMP_DIR', main.config.DOWNLOAD_DIR)
    monkeypatch.setattr(main.config, 'OIDC_ENABLED', True, raising=False)
    monkeypatch.setattr(main.config, 'DOWNLOAD_DIRS_INDEXABLE', True)
    monkeypatch.setattr(main.config, 'DELETE_FILE_ON_TRASHCAN', 'true')
    monkeypatch.setattr(main.config, 'ALLOW_YTDL_OPTIONS_OVERRIDES', True)
    monkeypatch.setattr(main.config, 'PUBLIC_HOST_URL', 'https://cdn.example/raw/')
    monkeypatch.setattr(main, '_user_scopes', {})
    monkeypatch.setattr(main, '_user_workers', None)
    monkeypatch.setattr(main, 'dqueue', None)
    monkeypatch.setattr(main, 'submgr', None)

    def extract(self, url, *args, **kwargs):
        return {'_type': 'video', 'id': url.rsplit('/', 1)[-1], 'url': url, 'title': 'Shared title'}

    async def download(self, notifier, executor):
        self.info.status = 'downloading'
        await notifier.updated(self.info)
        self.info.filename = 'same% name.mp4'
        owner_dir = Path(self.download_dir)
        (owner_dir / self.info.filename).write_bytes(owner_dir.name.encode())
        self.info.status = 'finished'

    monkeypatch.setattr(DownloadQueue, '_DownloadQueue__extract_info', extract)
    monkeypatch.setattr(Download, 'start', download)
    monkeypatch.setattr(subscriptions, 'extract_flat_playlist', lambda *a, **kw: (
        {'_type': 'playlist', 'title': 'Feed'},
        [{'id': 'video', 'url': URL, 'title': 'Video'}],
    ))

    async def introspect(token):
        return Principal(OWNERS[token], int(time.time()) + 60)

    def client():
        settings = OidcSettings(
            issuer=ISSUER, public_url='https://media.example', client_id='web', client_secret='test',
            api_client_id='api', api_client_secret='test', audience='project', required_role='access',
            allowed_client_ids=frozenset({'test-client'}), prefix='/',
        )
        oidc = OidcWeb(settings, set())
        monkeypatch.setattr(oidc.provider, 'introspect', introspect)
        app = web.Application(middlewares=[oidc.middleware, main.state_dir_guard])
        sio = AuthenticatedSocketServer(async_mode='aiohttp')
        monkeypatch.setattr(main, 'sio', sio)
        sio.attach(app)
        oidc.setup(app, sio)
        sio.on('connect', main.connect)
        app.on_startup.append(main._download_queue_startup)
        app.on_cleanup.append(main._shutdown_download_manager)
        app.on_response_prepare.append(main.on_prepare)
        app.on_response_prepare.append(main.download_headers)
        for path, handler in (
            ('add', main.add), ('start', main.start), ('delete', main.delete),
            ('retry', main.retry), ('cancel-add', main.cancel_add), ('subscribe', main.subscribe),
            ('subscriptions/update', main.subscriptions_update),
            ('subscriptions/delete', main.subscriptions_delete),
            ('subscriptions/check', main.subscriptions_check),
            ('upload-cookies', main.upload_cookies), ('delete-cookies', main.delete_cookies),
        ):
            app.router.add_post('/' + path, handler)
        app.router.add_get('/history', main.history)
        app.router.add_get('/subscriptions', main.subscriptions_list)
        app.router.add_get('/cookie-status', main.cookie_status)
        app.router.add_static('/download', main.config.DOWNLOAD_DIR, show_index=True)
        app.router.add_static('/audio_download', main.config.AUDIO_DOWNLOAD_DIR, show_index=True)
        return TestClient(TestServer(app))

    return client


def headers(user):
    return {'Authorization': f'Bearer {user}'}


async def call(client, user, path, body=None):
    if body is None:
        response = await client.get(path, headers=headers(user))
    else:
        response = await client.post(path, headers=headers(user), json=body)
    assert response.status == 200, await response.text()
    return await response.json(content_type=None)


async def start_socket(client, user):
    ws = await client.ws_connect('/socket.io/?EIO=4&transport=websocket', headers=headers(user))
    assert (await ws.receive_str(timeout=3)).startswith('0')
    await ws.send_str('40')
    return ws


async def through_event(ws, last):
    events = []
    while True:
        packet = await ws.receive_str(timeout=3)
        if packet.startswith('42'):
            event, data = json.loads(packet[2:])
            events.append((event, json.loads(data)))
            if event == last:
                return events


async def test_owner_queue_history_realtime_and_files(native):
    alice_key = owner_key(OWNERS['alice'])
    bob_key = owner_key(OWNERS['bob'])
    async with native() as client:
        assert (await client.get('/history')).status == 401
        assert (await client.get('/download/')).status == 401
        async with await start_socket(client, 'alice') as alice, await start_socket(client, 'bob') as bob:
            assert dict(await through_event(alice, 'custom_dirs'))['all'] == [[], []]
            assert dict(await through_event(bob, 'custom_dirs'))['all'] == [[], []]

            assert (await call(client, 'alice', '/add', ADD))['status'] == 'ok'
            assert dict(await through_event(alice, 'added'))['added']['url'] == URL
            await main.sio.emit('test_barrier', 'null')
            assert await through_event(alice, 'test_barrier') == [('test_barrier', None)]
            assert await through_event(bob, 'test_barrier') == [('test_barrier', None)]
            for route, body in (
                ('/start', {'ids': [URL]}),
                ('/delete', {'ids': [URL], 'where': 'queue'}),
                ('/cancel-add', {}),
            ):
                await call(client, 'bob', route, body)
            assert main._user_scopes[alice_key].queue._add_generation == 0
            assert (await call(client, 'bob', '/history'))['pending'] == []
            assert (await call(client, 'alice', '/history'))['pending'][0]['url'] == URL

            assert (await call(client, 'bob', '/add', ADD))['status'] == 'ok'
            assert dict(await through_event(bob, 'added'))['added']['url'] == URL
            await call(client, 'alice', '/start', {'ids': [URL]})
            events = dict(await through_event(alice, 'completed'))
            assert events['updated']['url'] == URL
            assert events['completed']['url'] == URL
            await main.sio.emit('test_barrier', 'null')
            assert await through_event(alice, 'test_barrier') == [('test_barrier', None)]
            assert await through_event(bob, 'test_barrier') == [('test_barrier', None)]
            assert (await call(client, 'bob', '/history'))['pending'][0]['url'] == URL
            assert (await call(client, 'bob', '/history'))['done'] == []
            assert (await call(client, 'bob', '/retry', {'id': URL}))['status'] == 'error'
            await call(client, 'bob', '/delete', {'where': 'done', 'ids': [URL], 'delete_files': True})

            media = '/download/' + quote('same% name.mp4')
            assert (await client.get(media, headers=headers('bob'))).status == 404
            response = await client.get(media, headers={**headers('alice'), 'Range': 'bytes=0-7'})
            assert response.status == 206
            assert response.headers['Cache-Control'] == 'private, no-store'
            assert await response.read() == alice_key[:8].encode()
            await call(client, 'bob', '/start', {'ids': [URL]})
            assert dict(await through_event(bob, 'completed'))['completed']['url'] == URL
            assert await (await client.get(media, headers=headers('bob'))).read() == bob_key.encode()
            assert (await client.head(media, headers=headers('alice'))).status == 200

            alice_config = main._user_scopes[alice_key].config
            (Path(alice_config.AUDIO_DOWNLOAD_DIR) / 'track.mp3').write_bytes(b'alice audio')
            assert (await client.get('/audio_download/track.mp3', headers=headers('bob'))).status == 404
            assert await (await client.get('/audio_download/track.mp3', headers=headers('alice'))).read() == b'alice audio'
            (Path(alice_config.DOWNLOAD_DIR) / 'other-user').symlink_to(main._user_scopes[bob_key].config.DOWNLOAD_DIR)
            assert (await client.get('/download/other-user/' + quote('same% name.mp4'), headers=headers('alice'))).status == 404
            await main.sio.emit('test_barrier', 'null')
            assert await through_event(alice, 'test_barrier') == [('test_barrier', None)]
            assert await through_event(bob, 'test_barrier') == [('test_barrier', None)]

            await call(client, 'alice', '/delete', {'where': 'done', 'ids': [URL], 'delete_files': True})
            await through_event(alice, 'cleared')
            assert (await client.get(media, headers=headers('alice'))).status == 404
            assert await (await client.get(media, headers=headers('bob'))).read() == bob_key.encode()

            # Drain each socket through a server-side barrier. No queued event
            # from the other owner can precede that barrier.
            await main.sio.emit('test_barrier', 'null')
            assert await through_event(alice, 'test_barrier') == [('test_barrier', None)]
            assert await through_event(bob, 'test_barrier') == [('test_barrier', None)]

    async with native() as client:
        assert (await call(client, 'alice', '/history'))['done'] == []
        assert (await call(client, 'bob', '/history'))['done'][0]['url'] == URL


async def test_owner_subscriptions_cookies_folders_and_restore(native, monkeypatch):
    async with native() as client:
        alice_sub = (await call(client, 'alice', '/subscribe', ADD))['subscription']
        assert await call(client, 'bob', '/subscriptions') == []
        bob_sub = (await call(client, 'bob', '/subscribe', ADD))['subscription']
        assert alice_sub['id'] != bob_sub['id']
        await call(client, 'bob', '/subscriptions/delete', {'ids': [alice_sub['id']]})
        assert (await call(client, 'bob', '/subscriptions/update', {
            'id': alice_sub['id'], 'name': 'Changed',
        }))['status'] == 'error'
        await call(client, 'bob', '/subscriptions/check', {'ids': [alice_sub['id']]})
        assert (await call(client, 'alice', '/subscriptions'))[0]['name'] == 'Feed'
        # A due check runs without an HTTP request and must still enqueue into
        # the subscription owner's queue.
        alice = main._user_scopes[owner_key(OWNERS['alice'])]
        alice.subscriptions.get(alice_sub['id']).last_checked = 0
        with monkeypatch.context() as patch:
            patch.setattr(subscriptions, 'extract_flat_playlist', lambda *a, **kw: (
                {'_type': 'playlist', 'title': 'Feed'},
                [{'id': 'new', 'url': OTHER_URL, 'title': 'New video'}],
            ))
            await alice.subscriptions.run_due_checks()
        assert [item['url'] for item in (await call(client, 'alice', '/history'))['pending']] == [OTHER_URL]
        assert (await call(client, 'bob', '/history'))['pending'] == []
        await call(client, 'alice', '/delete', {'where': 'queue', 'ids': [OTHER_URL]})

        jar = b'# Netscape HTTP Cookie File\n'
        form = FormData()
        form.add_field('cookies', jar, filename='cookies.txt')
        response = await client.post('/upload-cookies', headers=headers('alice'), data=form)
        assert response.status == 200
        assert (await call(client, 'alice', '/cookie-status'))['has_cookies']
        assert not (await call(client, 'bob', '/cookie-status'))['has_cookies']
        assert (await client.post('/delete-cookies', headers=headers('bob'))).status == 400
        bob = main._user_scopes[owner_key(OWNERS['bob'])]
        assert Path(alice.config.cookies_path).read_bytes() == jar
        assert alice.queue._build_ytdl_options()['cookiefile'] == alice.config.cookies_path
        assert 'cookiefile' not in bob.queue._build_ytdl_options()
        assert (await client.get('/download/cookies.txt', headers=headers('alice'))).status == 404

        assert (await call(client, 'alice', '/add', {**ADD, 'folder': 'alice-only'}))['status'] == 'ok'
        assert (await call(client, 'bob', '/add', {**ADD, 'url': OTHER_URL, 'folder': 'bob-only'}))['status'] == 'ok'
        rejected = await client.post('/add', headers=headers('bob'), json={
            **ADD, 'ytdl_options_overrides': {'cookiefile': alice.config.cookies_path},
        })
        assert rejected.status == 400

    async with native() as client:
        for user, folder, url in (('alice', 'alice-only', URL), ('bob', 'bob-only', OTHER_URL)):
            ws = await start_socket(client, user)
            try:
                events = dict(await through_event(ws, 'custom_dirs'))
                assert [key for key, _ in events['all'][0]] == [url]
                assert events['custom_dirs']['download_dir'] == ['', folder]
                assert events['configuration']['PUBLIC_HOST_URL'] == 'download/'
                assert events['configuration']['ALLOW_YTDL_OPTIONS_OVERRIDES'] is False
                assert len(events['subscriptions_all']) == 1
            finally:
                await ws.close()
        assert (await call(client, 'alice', '/cookie-status'))['has_cookies']
        await call(client, 'alice', '/delete-cookies', {})
        assert not (await call(client, 'alice', '/cookie-status'))['has_cookies']


async def test_legacy_static_mount_cannot_serve_private_media(native, monkeypatch):
    async with native() as client:
        await call(client, 'alice', '/history')
        scope = main._user_scopes[owner_key(OWNERS['alice'])]
        (Path(scope.config.DOWNLOAD_DIR) / 'private.mp4').write_bytes(b'private')
        (Path(main.config.DOWNLOAD_DIR) / 'legacy.mp4').write_bytes(b'legacy')
    monkeypatch.setattr(main.config, 'OIDC_ENABLED', False)
    private_rel = Path(scope.config.DOWNLOAD_DIR).relative_to(main.config.DOWNLOAD_DIR)
    app = web.Application(middlewares=[main.state_dir_guard])
    app.router.add_static('/download', main.config.DOWNLOAD_DIR, show_index=True)
    async with TestClient(TestServer(app)) as client:
        assert (await client.get(f'/download/{private_rel}/private.mp4')).status == 404
        assert await (await client.get('/download/legacy.mp4')).read() == b'legacy'


def test_owner_key_includes_issuer():
    assert owner_key((ISSUER, 'alice')) != owner_key(('https://another.example', 'alice'))
