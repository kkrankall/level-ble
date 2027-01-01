"""Credentials for the Bixby key exchange, from a config entry."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .bixby import load_private_key, load_public_key
from .const import CONF_ACCOUNT_UUID, CONF_DEVICE, CONF_PRIVATE_KEY
from .keystore import async_decrypt

Credentials = tuple[UUID, Any, UUID, Any]


async def async_credentials(hass: HomeAssistant, entry: ConfigEntry) -> Credentials:
    """(account UUID, account key, lock UUID, lock key) for the user key exchange.

    The account key is decrypted for each command and not kept. Raises
    KeyStoreError if it can't be, and ValueError if something is missing.
    """
    data = entry.data
    device = data[CONF_DEVICE]
    if not data.get(CONF_ACCOUNT_UUID):
        raise ValueError("the account UUID is missing; sign in to Level again")
    if not device.get("public_key"):
        raise ValueError("Level's account data has no public key for this lock")
    private_key = await async_decrypt(hass, data.get(CONF_PRIVATE_KEY) or "", device["uuid"])
    return (
        UUID(str(data[CONF_ACCOUNT_UUID])),
        load_private_key(private_key),
        UUID(str(device["uuid"])),
        load_public_key(device["public_key"]),
    )
