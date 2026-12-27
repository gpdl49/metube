"""MeTube browser sessions and authentication at the HTTP/Engine.IO boundary."""

import asyncio
from dataclasses import dataclass, field
from hashlib import sha256
import html
import re
import secrets
import time
from urllib.parse import parse_qs

import socketio
from aiohttp import web
from aiohttp.web_log import AccessLogger
from yarl import URL

from oidc_provider import AccessDenied, InvalidCredential, OidcProvider, Principal, ProviderUnavailable

_LOGIN_SECONDS = 300
_SESSION_SECONDS = 8 * 60 * 60
_MAX_SESSIONS = 4096
_BEARER = re.compile(r'Bearer +([A-Za-z0-9._~+/-]+=*)', re.IGNORECASE)
_SOCKET_CREDENTIAL = web.RequestKey('oidc_socket_credential')


@dataclass(frozen=True)
class Login:
    state: str
    nonce: str
    verifier: str = field(repr=False)
    expires_at: float


@dataclass(frozen=True)
class Credential:
    owner: tuple[str, str]
    expires_at: float
    binding: str = field(repr=False)
    browser: bool


@dataclass(frozen=True)
class SocketBinding:
    credential: Credential
    timer: asyncio.TimerHandle


class OidcAccessLogger(AccessLogger):
    def log(self, request, response, duration):
        # The default access format includes the authorization code and state.
        if not request.path.endswith('/auth/callback'):
            super().log(request, response, duration)


class OidcWeb:
    def __init__(self, settings, cors_origins):
        self.provider = OidcProvider(settings)
        self.prefix = settings.prefix
        public_origin = str(URL(settings.public_url).origin())
        self.cookie_origins = {public_origin}
        if '*' not in cors_origins:
            self.cookie_origins.update(cors_origins)
        # Keep cookies host-only and separate multiple MeTube prefixes on one host.
        suffix = sha256((public_origin + self.prefix).encode()).hexdigest()[:16]
        self.session_cookie = f'__Host-metube-session-{suffix}'
        self.login_cookie = f'__Host-metube-login-{suffix}'
        self._logins = {}
        self._sessions = {}
        self._public_handlers = {self.login, self.callback, self.logout, self.signed_out, self.health}

    def setup(self, app, sio):
        self.sio = sio
        app.router.add_get(self.prefix + 'auth/login', self.login, allow_head=False)
        app.router.add_get(self.prefix + 'auth/callback', self.callback, allow_head=False)
        app.router.add_post(self.prefix + 'auth/logout', self.logout)
        app.router.add_get(self.prefix + 'auth/signed-out', self.signed_out)
        app.router.add_get(self.prefix + 'healthz', self.health)
        app.cleanup_ctx.append(self._lifecycle)
        app.on_response_prepare.append(self._response_headers)

    async def _lifecycle(self, _app):
        async with self.provider:
            yield
        for socket in self.sio.bindings.values():
            socket.timer.cancel()
        self.sio.bindings.clear()

    async def _response_headers(self, request, response):
        response.headers['Cache-Control'] = 'private, no-store'
        if request.path.startswith(self.prefix + 'auth/'):
            response.headers['Referrer-Policy'] = 'no-referrer'

    @staticmethod
    def _remember(store, value):
        now = time.time()
        if len(store) >= _MAX_SESSIONS:
            for key, existing in list(store.items()):
                if existing.expires_at <= now:
                    del store[key]
        if len(store) >= _MAX_SESSIONS:
            raise web.HTTPServiceUnavailable(text='Too many active sessions')
        key = secrets.token_urlsafe(32)
        store[key] = value
        return key

    @staticmethod
    def _set_cookie(response, name, value, max_age):
        response.set_cookie(name, value, max_age=max_age, path='/', secure=True,
                            httponly=True, samesite='Lax')

    @staticmethod
    def _clear_cookie(response, name):
        # __Host- requirements apply to the deletion cookie as well.
        response.set_cookie(name, '', max_age=0, path='/', secure=True, httponly=True,
                            samesite='Lax')

    def _browser_credential(self, request):
        session_id = request.cookies.get(self.session_cookie)
        principal = self._sessions.get(session_id)
        if principal is None:
            return None
        if principal.expires_at <= time.time():
            self._sessions.pop(session_id, None)
            return None
        return Credential(principal.owner, principal.expires_at, session_id, browser=True)

    def _require_cookie_origin(self, request):
        origin = request.headers.get('Origin')
        fetch_site = request.headers.get('Sec-Fetch-Site')
        if (origin and origin not in self.cookie_origins
                or not origin and fetch_site in ('same-site', 'cross-site')):
            raise web.HTTPForbidden(text='Cross-origin session request refused')

    async def _end_session(self, request):
        session_id = request.cookies.get(self.session_cookie)
        if self._sessions.pop(session_id, None) is not None:
            await self.sio.disconnect_browser(session_id)

    @staticmethod
    def _unauthorized(invalid=False):
        error = ', error="invalid_token"' if invalid else ''
        return web.HTTPUnauthorized(
            text='Authentication required', headers={'WWW-Authenticate': f'Bearer realm="MeTube"{error}'}
        )

    @web.middleware
    async def middleware(self, request, handler):
        path = request.path
        if request.match_info.handler in self._public_handlers or request.method == 'OPTIONS':
            # Only the application's preflight handlers run on OPTIONS.
            return await handler(request)

        authorization = request.headers.getall('Authorization', [])
        is_socket = request.match_info.handler == self.sio.eio.handle_request
        if authorization:
            match = _BEARER.fullmatch(authorization[0]) if len(authorization) == 1 else None
            if not match:
                raise self._unauthorized(invalid=True)
            token = match[1]
            try:
                principal = await self.provider.introspect(token)
            except InvalidCredential:
                raise self._unauthorized(invalid=True) from None
            except AccessDenied:
                raise web.HTTPForbidden(text='Access denied') from None
            except ProviderUnavailable:
                raise web.HTTPServiceUnavailable(text='Authentication provider unavailable') from None
            credential = Credential(principal.owner, principal.expires_at,
                                    sha256(token.encode('ascii')).hexdigest(), browser=False)
        else:
            credential = self._browser_credential(request)
            if credential is None:
                if request.method in ('GET', 'HEAD') and path in ('/', self.prefix, self.prefix[:-1]):
                    raise web.HTTPFound(self.prefix + 'auth/login')
                raise self._unauthorized()
            if is_socket or request.method not in ('GET', 'HEAD'):
                self._require_cookie_origin(request)

        request['oidc_owner'] = credential.owner
        if is_socket:
            query = parse_qs(request.query_string, keep_blank_values=True)
            if 'j' in query:
                raise web.HTTPBadRequest(text='JSONP transport is unavailable')
            sids = query.get('sid', [])
            if len(sids) > 1 or sids and not sids[0]:
                raise web.HTTPBadRequest(text='Invalid Engine.IO session')
            request[_SOCKET_CREDENTIAL] = credential
            if sids:
                self.sio.require_binding(sids[0], credential)
        return await handler(request)

    async def login(self, request):
        try:
            pending = Login(secrets.token_urlsafe(32), secrets.token_urlsafe(32),
                            secrets.token_urlsafe(48), time.time() + _LOGIN_SECONDS)
            url = await self.provider.authorization_url(pending.state, pending.nonce, pending.verifier)
        except ProviderUnavailable:
            raise web.HTTPServiceUnavailable(text='Authentication provider unavailable') from None
        self._logins.pop(request.cookies.get(self.login_cookie), None)
        login_id = self._remember(self._logins, pending)
        response = web.HTTPFound(url)
        self._set_cookie(response, self.login_cookie, login_id, _LOGIN_SECONDS)
        raise response

    async def callback(self, request):
        login_id = request.cookies.get(self.login_cookie)
        pending = self._logins.get(login_id)
        states = request.query.getall('state', [])
        if (pending is None or pending.expires_at <= time.time()
                or len(states) != 1 or not secrets.compare_digest(
                    pending.state.encode(), states[0].encode()
                )):
            raise web.HTTPBadRequest(text='Invalid or expired login attempt')
        del self._logins[login_id]
        codes = request.query.getall('code', [])
        if 'error' in request.query or len(codes) != 1 or not codes[0]:
            raise web.HTTPBadRequest(text='Login did not complete')
        try:
            principal = await self.provider.exchange(codes[0], pending.verifier, pending.nonce)
        except InvalidCredential:
            raise self._unauthorized(invalid=True) from None
        except AccessDenied:
            raise web.HTTPForbidden(text='Access denied') from None
        except ProviderUnavailable:
            raise web.HTTPServiceUnavailable(text='Authentication provider unavailable') from None

        await self._end_session(request)
        now = int(time.time())
        expiry = min(principal.expires_at, now + _SESSION_SECONDS)
        if expiry <= now:
            raise self._unauthorized(invalid=True)
        session_id = self._remember(self._sessions, Principal(principal.owner, expiry))
        response = web.HTTPSeeOther(self.prefix)
        self._clear_cookie(response, self.login_cookie)
        self._set_cookie(response, self.session_cookie, session_id, expiry - now)
        raise response

    async def logout(self, request):
        self._require_cookie_origin(request)
        self._logins.pop(request.cookies.get(self.login_cookie), None)
        await self._end_session(request)
        response = web.HTTPSeeOther(self.prefix + 'auth/signed-out')
        self._clear_cookie(response, self.session_cookie)
        self._clear_cookie(response, self.login_cookie)
        raise response

    async def signed_out(self, _request):
        login_url = html.escape(self.prefix + 'auth/login', quote=True)
        return web.Response(content_type='text/html', text=(
            '<!doctype html><html lang="en"><meta charset="utf-8"><title>MeTube</title>'
            f'<h1>Signed out of MeTube</h1><a href="{login_url}">Sign in</a></html>'
        ))

    async def health(self, _request):
        return web.Response(text='ok')


class AuthenticatedSocketServer(socketio.AsyncServer):
    """Bind an Engine.IO SID before it can open a Socket.IO namespace."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.bindings = {}

    def require_binding(self, sid, credential):
        binding = self.bindings.get(sid)
        if binding is None or binding.credential.expires_at <= time.time():
            raise OidcWeb._unauthorized()
        original = binding.credential
        if (original.owner != credential.owner or original.browser != credential.browser
                or original.binding != credential.binding):
            raise web.HTTPForbidden(text='Engine.IO session credentials changed')

    async def _handle_eio_connect(self, eio_sid, environ):
        request = environ['aiohttp.request']
        credential = request.get(_SOCKET_CREDENTIAL)
        now = time.time()
        if credential is None or credential.expires_at <= now:
            return False
        closes_at = min(credential.expires_at, now + _SESSION_SECONDS)
        timer = asyncio.get_running_loop().call_later(
            closes_at - now, self.start_background_task, self._close, eio_sid,
        )
        self.bindings[eio_sid] = SocketBinding(credential, timer)
        return await super()._handle_eio_connect(eio_sid, environ)

    async def _handle_eio_message(self, eio_sid, data):
        binding = self.bindings.get(eio_sid)
        if binding and binding.credential.expires_at > time.time():
            await super()._handle_eio_message(eio_sid, data)

    def _forget(self, eio_sid):
        binding = self.bindings.pop(eio_sid, None)
        if binding:
            binding.timer.cancel()

    async def _handle_eio_disconnect(self, eio_sid, reason):
        self._forget(eio_sid)
        await super()._handle_eio_disconnect(eio_sid, reason)

    async def _close(self, sid):
        self._forget(sid)
        # Engine.IO drains its close packet before disconnect() returns. A
        # polling client may have no GET outstanding, so bound the wait.
        try:
            async with asyncio.timeout(1):
                await self.eio.disconnect(sid)
        except TimeoutError:
            pass

    async def disconnect_browser(self, session_id):
        sids = [sid for sid, binding in self.bindings.items()
                if binding.credential.browser and binding.credential.binding == session_id]
        await asyncio.gather(*(self._close(sid) for sid in sids))
