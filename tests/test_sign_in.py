"""Whole sign-ins against a pretend Level server: two-factor, sign in again, key storage."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from pathlib import Path
from unittest.mock import patch

import pytest
from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry
from pytest_homeassistant_custom_component.test_util.aiohttp import AiohttpClientMocker

from custom_components.level_ble.api import API_BASE
from custom_components.level_ble.const import DOMAIN
from custom_components.level_ble.keychain import bson_encode, chacha20, derive_password_key
from custom_components.level_ble.keystore import (
    DEFAULT_KEY_FILE,
    ENV_KEY_FILE,
    KeyStoreError,
    async_decrypt,
    async_encrypt,
)

from .conftest import ACCOUNT_UUID, ENTRY_DATA, LOCK_PUBLIC_HEX, LOCK_UUID, USER_PRIVATE_HEX

pytestmark = pytest.mark.usefixtures("enable_bluetooth")

PASSWORD = "correct horse"
USER_INPUT = {"email": "user@example.com", "password": PASSWORD}
LOGIN = f"{API_BASE}/v2/login"
ACCOUNT = f"{API_BASE}/v2/account/get"
CONTACTS = f"{API_BASE}/v1/2fa/contacts"
SEND = f"{API_BASE}/v1/2fa/otp/send"
CONFIRM = f"{API_BASE}/v1/2fa/confirm"


def account(lock_uuid: str = LOCK_UUID) -> dict:
    """An account as Level sends it, its key sealed with the password."""
    blob_key, nonce = b"\x07" * 32, b"\x01" * 12
    blob = chacha20(blob_key, nonce, bson_encode({"privateKey": list(bytes.fromhex(USER_PRIVATE_HEX))}))
    return {
        "uuid": ACCOUNT_UUID,
        "blob": {"nonce": nonce.hex(), "value": blob.hex()},
        "encryptedBlobKeys": [
            {
                "name": "password",
                "nonce": nonce.hex(),
                "value": chacha20(derive_password_key(PASSWORD), nonce, blob_key).hex(),
            }
        ],
        "Location": [
            {
                "LocationName": "Home",
                "devices": [
                    {"DeviceUUID": lock_uuid, "name": "Front Door", "device_publicKey": LOCK_PUBLIC_HEX}
                ],
            }
        ],
    }


@pytest.fixture
def level(aioclient_mock: AiohttpClientMocker) -> AiohttpClientMocker:
    """An account with two-factor sign-in on."""
    aioclient_mock.post(LOGIN, status=202, json={"status": []}, headers={"AccessToken": "temporary"})
    aioclient_mock.post(CONTACTS, json={"email": "u***@example.com", "phone": "***55"})
    aioclient_mock.post(SEND, text="")
    aioclient_mock.post(CONFIRM, text="", headers={"AccessToken": "session"})
    aioclient_mock.get(ACCOUNT, json=account())
    return aioclient_mock


def _calls(mock: AiohttpClientMocker, url: str) -> list[tuple[dict | None, dict]]:
    return [
        (json.loads(body) if body else None, headers)
        for _, called, body, headers in mock.mock_calls
        if str(called) == url
    ]


async def _start(hass: HomeAssistant) -> dict:
    return await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})


async def _next(hass: HomeAssistant, flow: dict, data: dict) -> dict:
    return await hass.config_entries.flow.async_configure(flow["flow_id"], data)


@pytest.fixture(autouse=True)
def no_setup():
    with patch("custom_components.level_ble.async_setup_entry", return_value=True) as setup:
        yield setup


async def test_two_factor_sign_in(hass: HomeAssistant, level: AiohttpClientMocker) -> None:
    flow = await _next(hass, await _start(hass), USER_INPUT)
    assert flow["step_id"] == "tfa_method"
    assert flow["description_placeholders"] == {"contacts": "u***@example.com, ***55"}
    assert not _calls(level, SEND)  # no code goes out before the choice

    flow = await _next(hass, flow, {"method": "phone"})
    assert flow["step_id"] == "tfa_code"
    flow = await _next(hass, flow, {"code": " 123456 "})
    assert flow["type"] is FlowResultType.CREATE_ENTRY

    assert _calls(level, LOGIN)[0][1]["X-Allow-TFA"] == "1"
    [(body, headers)] = _calls(level, SEND)
    assert body == {"method": "phone"} and headers["AccessToken"] == "temporary"
    [(body, headers)] = _calls(level, CONFIRM)
    assert body == {"hash": hashlib.sha256(b"123456").hexdigest()[:12]}
    assert headers["AccessToken"] == "temporary"
    [(_, headers)] = _calls(level, ACCOUNT)
    assert headers["AccessToken"] == "session"  # the temporary token is replaced

    stored = json.dumps(dict(flow["result"].data))
    for secret in (PASSWORD, USER_PRIVATE_HEX, "session", "temporary", "123456"):
        assert secret not in stored
    key = await async_decrypt(hass, flow["result"].data["private_key"], LOCK_UUID)
    assert key.hex() == USER_PRIVATE_HEX


async def test_wrong_code_then_new_code(hass: HomeAssistant, level: AiohttpClientMocker) -> None:
    flow = await _next(hass, await _start(hass), USER_INPUT)
    flow = await _next(hass, flow, {"method": "email"})
    for status in (400, 401, 403):
        level.clear_requests()
        level.post(CONFIRM, status=status, text="no")
        flow = await _next(hass, flow, {"code": "000000"})
        assert (flow["step_id"], flow["errors"]) == ("tfa_code", {"code": "invalid_code"})
    for status, error in ((429, "rate_limited"), (503, "cannot_connect")):
        level.clear_requests()
        level.post(CONFIRM, status=status)
        flow = await _next(hass, flow, {"code": "000000"})
        assert flow["errors"] == {"base": error}
    flow = await _next(hass, flow, {})
    assert flow["errors"] == {"code": "invalid_code"}

    level.clear_requests()
    level.post(SEND, text="")
    level.post(CONFIRM, text="")  # no new token: the app keeps the old one
    level.get(ACCOUNT, json=account())
    flow = await _next(hass, flow, {"resend": True})
    assert (flow["step_id"], flow["errors"]) == ("tfa_code", {})
    assert _calls(level, SEND)[0][0] == {"method": "email"}
    flow = await _next(hass, flow, {"code": "123456"})
    assert flow["type"] is FlowResultType.CREATE_ENTRY
    assert _calls(level, ACCOUNT)[0][1]["AccessToken"] == "temporary"


async def test_contacts_and_sending_can_fail(hass: HomeAssistant, level: AiohttpClientMocker) -> None:
    level.clear_requests()
    level.post(LOGIN, json={"status": ["tfaEnabled"]}, headers={"AccessToken": "temporary"})
    level.post(CONTACTS, status=500)
    level.post(SEND, status=429)
    flow = await _next(hass, await _start(hass), USER_INPUT)
    assert flow["step_id"] == "tfa_method"
    flow = await _next(hass, flow, {"method": "email"})
    assert (flow["step_id"], flow["errors"]) == ("tfa_method", {"base": "rate_limited"})


async def test_server_replies_stay_out_of_the_log(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="custom_components.level_ble")
    for kwargs in ({"status": 500, "text": "secret-reply"}, {"text": "secret-reply"}):
        aioclient_mock.clear_requests()
        aioclient_mock.post(LOGIN, headers={"AccessToken": "t"}, **kwargs)
        flow = await _next(hass, await _start(hass), USER_INPUT)
        assert flow["errors"] == {"base": "cannot_connect"}
    assert "sign-in failed" in caplog.text
    assert "secret-reply" not in caplog.text and PASSWORD not in caplog.text


def _entry(hass: HomeAssistant, **kwargs) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id=LOCK_UUID, title="Front Door", **{"version": 2, "data": ENTRY_DATA, **kwargs}
    )
    entry.add_to_hass(hass)
    return entry


@pytest.mark.parametrize("start", ["reauth", "reconfigure"])
async def test_sign_in_again_updates_the_same_lock(
    hass: HomeAssistant, level: AiohttpClientMocker, start: str
) -> None:
    entry = _entry(hass, data={**ENTRY_DATA, "private_key": "aesgcm1:broken"})
    flow = await getattr(entry, f"start_{start}_flow")(hass)
    assert flow["step_id"] == "user"
    flow = await _next(hass, flow, USER_INPUT)
    flow = await _next(hass, flow, {"method": "email"})
    flow = await _next(hass, flow, {"code": "123456"})
    assert (flow["type"], flow["reason"]) == (FlowResultType.ABORT, f"{start}_successful")
    assert (await async_decrypt(hass, entry.data["private_key"], LOCK_UUID)).hex() == USER_PRIVATE_HEX
    assert len(hass.config_entries.async_entries(DOMAIN)) == 1


async def test_sign_in_again_with_another_account(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    entry = _entry(hass)
    aioclient_mock.post(LOGIN, json={}, headers={"AccessToken": "session"})
    aioclient_mock.get(ACCOUNT, json=account("some-other-lock"))
    flow = await _next(hass, await entry.start_reauth_flow(hass), USER_INPUT)
    assert flow["reason"] == "wrong_account"
    assert dict(entry.data) == ENTRY_DATA


async def test_old_entry_is_encrypted_on_upgrade(hass: HomeAssistant) -> None:
    old = {**ENTRY_DATA, "private_key": USER_PRIVATE_HEX, "token": "old-token"}
    entry = _entry(hass, version=1, data=old)
    assert await hass.config_entries.async_setup(entry.entry_id)
    assert entry.version == 2
    assert USER_PRIVATE_HEX not in str(entry.data) and "old-token" not in str(entry.data)
    assert (await async_decrypt(hass, entry.data["private_key"], LOCK_UUID)).hex() == USER_PRIVATE_HEX


async def test_key_file_is_private_and_tied_to_the_lock(
    hass: HomeAssistant, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "secrets" / "key"
    monkeypatch.setenv(ENV_KEY_FILE, str(path))
    sealed = await async_encrypt(hass, b"door key", "lock-1")
    assert path.stat().st_mode & 0o777 == 0o600
    assert len(base64.b64decode(path.read_text())) == 32
    assert sealed != await async_encrypt(hass, b"door key", "lock-1")  # fresh nonce each time
    assert await async_decrypt(hass, sealed, "lock-1") == b"door key"

    tampered = sealed[:-6] + ("A" if sealed[-6] != "A" else "B") + sealed[-5:]
    for value, context in ((sealed, "lock-2"), (tampered, "lock-1"), (b"door key".hex(), "lock-1")):
        with pytest.raises(KeyStoreError):
            await async_decrypt(hass, value, context)

    path.unlink()
    with pytest.raises(KeyStoreError, match="missing"):
        await async_decrypt(hass, sealed, "lock-1")
    assert not path.exists()  # reading never makes a new key
    path.write_text("short")
    with pytest.raises(KeyStoreError):
        await async_encrypt(hass, b"door key", "lock-1")
    assert path.read_text() == "short"  # a damaged key file is never overwritten


def test_default_key_file_is_left_out_of_backups() -> None:
    from pathlib import PurePath

    from homeassistant.components.backup.const import EXCLUDE_FROM_BACKUP

    assert any(PurePath(*DEFAULT_KEY_FILE).full_match(pattern) for pattern in EXCLUDE_FROM_BACKUP)
