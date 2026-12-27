"""ZITADEL OIDC discovery, code exchange and OAuth token introspection."""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx2
from authlib.integrations.base_client import OAuthError
from authlib.integrations.httpx_client import AsyncOAuth2Client
from authlib.oidc.core import CodeIDToken
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError, JoseError, MissingKeyError
from joserfc.jwk import KeySet

log = logging.getLogger(__name__)


class InvalidCredential(Exception):
    pass


class AccessDenied(Exception):
    pass


class ProviderUnavailable(Exception):
    pass


def _https_url(value):
    if not isinstance(value, str) or any(c.isspace() or c == '\\' for c in value):
        raise ValueError('expected an HTTPS URL')
    parsed = urlsplit(value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or '?' in value or '#' in value or parsed.port == 0):
        raise ValueError('expected an HTTPS URL without credentials, query or fragment')
    return parsed


@dataclass(frozen=True)
class OidcSettings:
    issuer: str
    public_url: str
    client_id: str
    client_secret: str = field(repr=False)
    api_client_id: str
    api_client_secret: str = field(repr=False)
    audience: str
    required_role: str
    allowed_client_ids: frozenset[str]
    prefix: str

    @classmethod
    def from_config(cls, config):
        keys = ('ISSUER', 'PUBLIC_URL', 'CLIENT_ID', 'CLIENT_SECRET', 'API_CLIENT_ID',
                'API_CLIENT_SECRET', 'API_AUDIENCE', 'REQUIRED_ROLE')
        values = {key: getattr(config, 'OIDC_' + key) for key in keys}
        for key, value in values.items():
            if not value.strip():
                raise ValueError('OIDC_' + key + ' is required when OIDC_ENABLED is true')
        for key in ('ISSUER', 'PUBLIC_URL'):
            try:
                parsed = _https_url(values[key])
            except ValueError:
                raise ValueError('OIDC_' + key + ' must be an absolute HTTPS URL') from None
            if key == 'PUBLIC_URL' and parsed.path.rstrip('/') + '/' != config.URL_PREFIX:
                raise ValueError('OIDC_PUBLIC_URL path must match URL_PREFIX')
        audience = values['API_AUDIENCE']
        if ':' in audience or any(c.isspace() for c in audience):
            raise ValueError('OIDC_API_AUDIENCE must be the ZITADEL project ID')
        clients = frozenset(item.strip() for item in config.OIDC_API_ALLOWED_CLIENT_IDS.split(',')
                            if item.strip())
        if config.OIDC_API_ALLOWED_CLIENT_IDS.strip() and not clients:
            raise ValueError('OIDC_API_ALLOWED_CLIENT_IDS must contain a client ID or be empty')
        return cls(*values.values(), clients, config.URL_PREFIX)

    @property
    def callback_url(self):
        return self.public_url.rstrip('/') + '/auth/callback'


@dataclass(frozen=True)
class Principal:
    owner: tuple[str, str]
    expires_at: int


def _audiences(value):
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return []


class OidcProvider:
    def __init__(self, settings):
        self.settings = settings
        self.http = None
        self.api = None
        self._metadata = None
        self._discovery_lock = asyncio.Lock()
        self._keys = None
        self._keys_expiry = 0
        self._keys_lock = asyncio.Lock()

    async def __aenter__(self):
        self.http = httpx2.AsyncClient(timeout=5, trust_env=False)
        self.api = AsyncOAuth2Client(
            self.settings.api_client_id, self.settings.api_client_secret,
            token_endpoint_auth_method='client_secret_basic', timeout=5, trust_env=False,
        )

    async def __aexit__(self, *exc):
        await self.api.aclose()
        await self.http.aclose()

    async def _get_json(self, url):
        try:
            response = await self.http.get(url)
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError
            return data
        except (httpx2.HTTPError, ValueError):
            log.warning('OIDC discovery or signing keys unavailable')
            raise ProviderUnavailable from None

    async def metadata(self):
        if self._metadata is None:
            async with self._discovery_lock:
                if self._metadata is None:
                    data = await self._get_json(
                        self.settings.issuer.rstrip('/') + '/.well-known/openid-configuration'
                    )
                    try:
                        if data.get('issuer') != self.settings.issuer:
                            raise ValueError
                        for endpoint in ('authorization_endpoint', 'token_endpoint',
                                         'introspection_endpoint', 'jwks_uri'):
                            _https_url(data.get(endpoint))
                    except ValueError:
                        log.warning('OIDC discovery issuer or endpoints are invalid')
                        raise ProviderUnavailable from None
                    self._metadata = data
        return self._metadata

    def _browser_client(self):
        settings = self.settings
        return AsyncOAuth2Client(
            settings.client_id, settings.client_secret, redirect_uri=settings.callback_url,
            token_endpoint_auth_method='client_secret_basic', code_challenge_method='S256',
            scope=('openid urn:zitadel:iam:org:projects:roles '
                   f'urn:zitadel:iam:org:project:id:{settings.audience}:aud'),
            timeout=5, trust_env=False,
        )

    async def authorization_url(self, state, nonce, verifier):
        metadata = await self.metadata()
        async with self._browser_client() as client:
            url, _ = client.create_authorization_url(
                metadata['authorization_endpoint'], state=state, nonce=nonce, code_verifier=verifier
            )
        return url

    async def _signing_keys(self, url, stale=None):
        async with self._keys_lock:
            if (self._keys is None or self._keys_expiry <= time.monotonic()
                    or self._keys is stale):
                try:
                    self._keys = KeySet.import_key_set(await self._get_json(url))
                except (JoseError, KeyError, TypeError, ValueError):
                    log.warning('OIDC signing key set is invalid')
                    raise ProviderUnavailable from None
                self._keys_expiry = time.monotonic() + 300
            return self._keys

    async def _id_claims(self, token, access_token, nonce, jwks_uri):
        keys = await self._signing_keys(jwks_uri)
        try:
            try:
                verified = jwt.decode(token, keys, algorithms=['RS256'])
            except (InvalidKeyIdError, MissingKeyError):
                keys = await self._signing_keys(jwks_uri, stale=keys)
                verified = jwt.decode(token, keys, algorithms=['RS256'])
            claims = CodeIDToken(
                verified.claims, verified.header, options={'iss': {'value': self.settings.issuer}},
                params={'client_id': self.settings.client_id, 'nonce': nonce,
                        'access_token': access_token},
            )
            claims.validate()
        except (JoseError, TypeError, ValueError):
            raise InvalidCredential from None
        if not claims.get('sub') or type(claims['exp']) is not int or claims['exp'] <= time.time():
            raise InvalidCredential
        return claims

    async def exchange(self, code, verifier, nonce):
        metadata = await self.metadata()
        try:
            async with self._browser_client() as client:
                token = await client.fetch_token(
                    metadata['token_endpoint'], grant_type='authorization_code',
                    code=code, code_verifier=verifier,
                )
        except OAuthError as exc:
            if exc.error == 'invalid_grant':
                raise InvalidCredential from None
            log.warning('OIDC authorization code exchange failed at the provider')
            raise ProviderUnavailable from None
        except (httpx2.HTTPError, TypeError, ValueError):
            log.warning('OIDC token endpoint unavailable')
            raise ProviderUnavailable from None
        access_token, id_token = token.get('access_token'), token.get('id_token')
        if not isinstance(access_token, str) or not isinstance(id_token, str):
            raise InvalidCredential
        claims = await self._id_claims(id_token, access_token, nonce, metadata['jwks_uri'])
        principal = await self.introspect(access_token, browser=True)
        if principal.owner != (claims['iss'], claims['sub']):
            raise InvalidCredential
        return Principal(principal.owner, min(principal.expires_at, claims['exp']))

    async def introspect(self, token, *, browser=False):
        metadata = await self.metadata()
        try:
            response = await self.api.introspect_token(
                metadata['introspection_endpoint'], token=token, token_type_hint='access_token'
            )
            response.raise_for_status()
            claims = response.json()
            if not isinstance(claims, dict) or type(claims.get('active')) is not bool:
                raise ValueError
        except (httpx2.HTTPError, ValueError):
            log.warning('OIDC token introspection unavailable')
            raise ProviderUnavailable from None

        settings = self.settings
        subject = claims.get('sub')
        expires_at = claims.get('exp')
        not_before = claims.get('nbf', 0)
        token_type = claims.get('token_type')
        now = time.time()
        if (not claims['active'] or claims.get('iss') != settings.issuer
                or settings.audience not in _audiences(claims.get('aud'))
                or not isinstance(subject, str) or not subject.strip()
                or type(expires_at) is not int or expires_at <= now
                or type(not_before) is not int or not_before > now
                or not isinstance(token_type, str) or token_type.lower() != 'bearer'):
            raise InvalidCredential

        allowed_clients = {settings.client_id} if browser else settings.allowed_client_ids
        client_id = claims.get('client_id')
        if allowed_clients and (not isinstance(client_id, str) or client_id not in allowed_clients):
            raise AccessDenied
        roles = claims.get(f'urn:zitadel:iam:org:project:{settings.audience}:roles')
        grant = roles.get(settings.required_role) if isinstance(roles, dict) else None
        if not isinstance(grant, dict) or not any(
            org and isinstance(domain, str) and domain for org, domain in grant.items()
        ):
            raise AccessDenied
        return Principal((settings.issuer, subject), expires_at)
