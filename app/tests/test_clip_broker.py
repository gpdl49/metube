from types import SimpleNamespace

import pytest
from aiohttp import web

import main
from clip_broker import register_clip_routes


def test_clip_paths_are_relative_to_sidecar_mount(tmp_path, monkeypatch):
    root = tmp_path / 'library'
    own = root / 'alice'
    other = root / 'bob'
    own.mkdir(parents=True)
    other.mkdir()
    for directory in (own, other):
        (directory / 'sample.mp4').write_bytes(b'clip')
    (own / 'link.mp4').symlink_to(other / 'sample.mp4')
    monkeypatch.setattr(main.config, 'DOWNLOAD_DIR', str(root))
    monkeypatch.setattr(main, '_oidc_owner', lambda request: request.get('owner'), raising=False)
    monkeypatch.setattr(main, '_user_config', lambda request: SimpleNamespace(DOWNLOAD_DIR=own),
                        raising=False)
    request = {'owner': ('issuer', 'alice')}
    assert main._owned_clip_path(request, 'sample.mp4') == 'alice/sample.mp4'
    assert main._owned_clip_path(request, '../bob/sample.mp4') is None
    assert main._owned_clip_path(request, 'link.mp4') is None
    with pytest.raises(web.HTTPForbidden):
        main._owned_clip_path({}, 'sample.mp4')


async def test_broker_denies_missing_media_before_contacting_worker(aiohttp_client):
    routes = web.RouteTableDef()
    register_clip_routes(routes, '/', lambda request, filename: None)
    app = web.Application()
    app.add_routes(routes)
    client = await aiohttp_client(app)
    clip = await client.post('/clips', json={'filename': 'absent.mp4', 'start': 0, 'end': 2})
    assert clip.status == 404
    subtitles = await client.get('/clips/subtitles?filename=absent.mp4')
    assert subtitles.status == 404


async def test_broker_streams_only_the_resolved_path(aiohttp_client, aiohttp_server, monkeypatch):
    import clip_broker

    worker = web.Application()

    async def render(request):
        assert 'Authorization' not in request.headers
        assert 'Cookie' not in request.headers
        assert await request.json() == {'filename': 'alice/test.mp4', 'start': 1, 'end': 4}
        return web.Response(body=b'clip', content_type='video/mp4')

    async def captions(request):
        assert request.query['filename'] == 'alice/test.mp4'
        return web.Response(text='WEBVTT', content_type='text/vtt')

    worker.router.add_post('/clips', render)
    worker.router.add_get('/clips/subtitles', captions)
    upstream = await aiohttp_server(worker)
    monkeypatch.setattr(clip_broker, '_CLIP_WORKER', str(upstream.make_url('/')).rstrip('/'))
    routes = web.RouteTableDef()
    register_clip_routes(routes, '/app/', lambda request, filename: 'alice/' + filename)
    app = web.Application()
    app.add_routes(routes)
    client = await aiohttp_client(app)
    clip = await client.post('/app/clips', json={'filename': 'test.mp4', 'start': 1, 'end': 4},
                             headers={'Authorization': 'Bearer test', 'Cookie': 'session=test'})
    assert clip.status == 200
    assert clip.content_type == 'video/mp4'
    assert await clip.read() == b'clip'
    subtitles = await client.get('/app/clips/subtitles?filename=test.mp4')
    assert subtitles.status == 200
    assert await subtitles.text() == 'WEBVTT'
