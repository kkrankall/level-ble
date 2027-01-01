"""Encrypt the account key before it goes into Home Assistant's config entry.

Home Assistant keeps config entries as readable JSON, so the account key (which
can open the door) is stored encrypted with AES-256-GCM. The encryption key is a
separate file, readable only by the user Home Assistant runs as:

- LEVEL_BLE_KEY_FILE, if that environment variable is set (for example a Docker
  secret or another path outside the config folder), otherwise
- <config>/.cache/level_ble.key, which Home Assistant's own backups leave out.

This protects the key in backups and copied config files. It can't protect it
from someone who can read both files, because Home Assistant has to be able to
use the key without asking for a password.
"""

from __future__ import annotations

import base64
import binascii
import os
import threading
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from homeassistant.core import HomeAssistant

ENV_KEY_FILE = "LEVEL_BLE_KEY_FILE"
DEFAULT_KEY_FILE = (".cache", "level_ble.key")
PREFIX = "aesgcm1:"
KEY_LENGTH = 32
NONCE_LENGTH = 12

_FILE_LOCK = threading.Lock()


class KeyStoreError(Exception):
    """The encryption key or the encrypted value can't be used."""


def key_path(hass: HomeAssistant) -> Path:
    custom = os.environ.get(ENV_KEY_FILE)
    return Path(custom) if custom else Path(hass.config.path(*DEFAULT_KEY_FILE))


def _read_key(path: Path) -> bytes:
    try:
        key = base64.b64decode(path.read_text("ascii").strip(), validate=True)
    except FileNotFoundError:
        raise
    except (OSError, ValueError, binascii.Error) as exc:
        raise KeyStoreError(f"can't read the encryption key file {path}") from exc
    if len(key) != KEY_LENGTH:
        raise KeyStoreError(f"the encryption key file {path} must hold {KEY_LENGTH} bytes in base64")
    return key


def _create_key(path: Path) -> bytes:
    """Write a new key under a temporary name, then move it into place whole."""
    key = os.urandom(KEY_LENGTH)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.new")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.unlink(missing_ok=True)
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(handle, "w", encoding="ascii") as file:
            file.write(base64.b64encode(key).decode() + "\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        raise KeyStoreError(f"can't create the encryption key file {path}") from exc
    return key


def _encrypt(path: Path, plain: bytes, context: str) -> str:
    with _FILE_LOCK:
        try:
            key = _read_key(path)
        except FileNotFoundError:
            key = _create_key(path)
    nonce = os.urandom(NONCE_LENGTH)
    sealed = AESGCM(key).encrypt(nonce, plain, context.encode())
    return PREFIX + base64.b64encode(nonce + sealed).decode()


def _decrypt(path: Path, value: str, context: str) -> bytes:
    if not value.startswith(PREFIX):
        raise KeyStoreError("the stored account key isn't in the encrypted format")
    try:
        key = _read_key(path)
    except FileNotFoundError as exc:
        raise KeyStoreError(f"the encryption key file {path} is missing") from exc
    try:
        raw = base64.b64decode(value[len(PREFIX) :], validate=True)
        return AESGCM(key).decrypt(raw[:NONCE_LENGTH], raw[NONCE_LENGTH:], context.encode())
    except (InvalidTag, ValueError) as exc:
        raise KeyStoreError("the stored account key can't be decrypted with the encryption key file") from exc


async def async_encrypt(hass: HomeAssistant, plain: bytes, context: str) -> str:
    """Encrypt for storage. `context` (the lock's UUID) ties the result to one lock."""
    return await hass.async_add_executor_job(_encrypt, key_path(hass), plain, context)


async def async_decrypt(hass: HomeAssistant, value: str, context: str) -> bytes:
    return await hass.async_add_executor_job(_decrypt, key_path(hass), value, context)
