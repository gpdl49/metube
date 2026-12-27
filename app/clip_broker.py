"""Forward an authorized media path to the pod-local Siphon Clips service."""

import asyncio
from collections.abc import Callable

from aiohttp import ClientError, ClientSession, ClientTimeout, web


_CLIP_WORKER = "http://127.0.0.1:8080"

def register_clip_routes(routes: web.RouteTableDef, prefix: str, resolve: Callable):
    """resolve(request, filename) must return an owned path relative to the clip media mount."""
    async def broker(request):
        if request.method == 'POST':
            if request.content_type != 'application/json':
                raise web.HTTPUnsupportedMediaType()
            try:
                payload = await request.json()
            except (ValueError, UnicodeError) as exc:
                raise web.HTTPBadRequest() from exc
            if not isinstance(payload, dict) or set(payload) != {'filename', 'start', 'end'}:
                raise web.HTTPBadRequest()
            filename = payload['filename']
        else:
            values = request.query.getall('filename', [])
            if len(values) != 1:
                raise web.HTTPBadRequest()
            filename = values[0]
        if not isinstance(filename, str) or not filename:
            raise web.HTTPBadRequest()
        owned_path = resolve(request, filename)
        if not owned_path:
            raise web.HTTPNotFound()
        if request.method == 'POST':
            url = f'{_CLIP_WORKER}/clips'
            options = {'json': {**payload, 'filename': owned_path}}
        else:
            url = f'{_CLIP_WORKER}/clips/subtitles'
            options = {'params': {'filename': owned_path}}
        try:
            async with ClientSession(timeout=ClientTimeout(total=360)) as session:
                async with session.request(request.method, url, allow_redirects=False, **options) as upstream:
                    if 300 <= upstream.status < 400:
                        raise web.HTTPBadGateway()
                    headers = {key: upstream.headers[key] for key in ('Content-Type', 'Retry-After')
                               if key in upstream.headers}
                    headers['Cache-Control'] = 'private, no-store'
                    response = web.StreamResponse(status=upstream.status, headers=headers)
                    await response.prepare(request)
                    async for chunk in upstream.content.iter_chunked(64 * 1024):
                        await response.write(chunk)
                    await response.write_eof()
                    return response
        except (ClientError, asyncio.TimeoutError) as exc:
            raise web.HTTPBadGateway() from exc

    routes.post(prefix + 'clips')(broker)
    routes.get(prefix + 'clips/subtitles', allow_head=False)(broker)
