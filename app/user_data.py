"""Storage and yt-dlp settings for an authenticated OIDC owner."""

import hashlib
import json
import os
import re
from pathlib import Path

PRIVATE_DIR = '.metube-oidc'
OWNER_KEY = re.compile(r'[0-9a-f]{64}')


def owner_key(owner: tuple[str, str]) -> str:
    # Encode both strings unambiguously, including punctuation and Unicode.
    return hashlib.sha256(json.dumps(owner, ensure_ascii=True).encode('ascii')).hexdigest()


def is_private_path(path: str) -> bool:
    return any(part.casefold() == PRIVATE_DIR for part in Path(path).parts)


def state_root(config) -> Path:
    return Path(config.STATE_DIR).resolve() / PRIVATE_DIR / 'state'


def _private_directory(path: Path) -> str:
    # The configured base may be a symlink. Within the private namespace, a
    # symlink must never turn one owner's root into another owner's directory.
    if path.resolve() != path:
        raise ValueError(f'Private storage directory resolves outside its assigned path: {path}')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return str(path)


class UserConfig:
    # Arbitrary yt-dlp settings can invoke external programs and access
    # server files. Presets and global options come from the operator.
    ALLOW_YTDL_OPTIONS_OVERRIDES = False

    def __init__(self, base, key: str):
        self._base = base
        self.STATE_DIR = _private_directory(state_root(base) / key)
        video_root = Path(base.DOWNLOAD_DIR).resolve()
        audio_root = Path(base.AUDIO_DOWNLOAD_DIR).resolve()
        temp_root = Path(base.TEMP_DIR).resolve()
        self.DOWNLOAD_DIR = _private_directory(video_root / PRIVATE_DIR / 'media' / key)
        self.AUDIO_DOWNLOAD_DIR = _private_directory(audio_root / PRIVATE_DIR / 'media' / key)
        self.TEMP_DIR = _private_directory(temp_root / PRIVATE_DIR / 'temp' / key)
        self.cookies_path = os.path.join(self.STATE_DIR, 'cookies.txt')

    def __getattr__(self, name):
        return getattr(self._base, name)

    def frontend_safe(self):
        return {
            **self._base.frontend_safe(),
            'OIDC_SESSION': True,
            'PUBLIC_HOST_URL': 'download/',
            'PUBLIC_HOST_AUDIO_URL': 'audio_download/',
            'ALLOW_YTDL_OPTIONS_OVERRIDES': self.ALLOW_YTDL_OPTIONS_OVERRIDES,
        }

    def apply_cookies(self, options: dict) -> None:
        options.pop('cookiesfrombrowser', None)
        options.pop('cookiefile', None)
        if os.path.isfile(self.cookies_path):
            options['cookiefile'] = self.cookies_path


def confine_ytdl_state(config, options: dict) -> None:
    """Apply private writable state paths after merging operator options."""
    if not isinstance(config, UserConfig):
        return
    config.apply_cookies(options)
    if options.get('cachedir') is not False:
        options['cachedir'] = os.path.join(config.STATE_DIR, 'yt-dlp-cache')
    archive = options.get('download_archive')
    if archive:
        name = hashlib.sha256(str(archive).encode('utf-8')).hexdigest()
        options['download_archive'] = os.path.join(config.STATE_DIR, f'archive-{name}.txt')
