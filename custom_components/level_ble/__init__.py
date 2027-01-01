"""Level BLE integration."""

from __future__ import annotations

import logging

from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.typing import ConfigType

from .const import CONF_DEVICE, CONF_PRIVATE_KEY, CONF_TOKEN, DOMAIN
from .credentials import async_credentials
from .entity import LevelConfigEntry
from .keystore import KeyStoreError, async_encrypt
from .monitor import LevelLockMonitor
from .services import async_setup_services

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

PLATFORMS: list[Platform] = [Platform.BINARY_SENSOR, Platform.LOCK, Platform.SENSOR]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register the developer actions, which work with or without a config entry."""
    async_setup_services(hass)
    return True


async def async_migrate_entry(hass: HomeAssistant, entry: LevelConfigEntry) -> bool:
    """Version 1 kept the account key and Level's session token as readable text."""
    if entry.version > 2:
        return False  # made by a newer version of this integration
    if entry.version == 1:
        data = {key: value for key, value in entry.data.items() if key != CONF_TOKEN}
        if data.get(CONF_PRIVATE_KEY):
            try:
                data[CONF_PRIVATE_KEY] = await async_encrypt(
                    hass, bytes.fromhex(data[CONF_PRIVATE_KEY]), data[CONF_DEVICE]["uuid"]
                )
            except (KeyStoreError, ValueError) as exc:
                _LOGGER.error("Could not encrypt the stored Level account key: %s", exc)
                return False
        hass.config_entries.async_update_entry(entry, data=data, version=2)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: LevelConfigEntry) -> bool:
    """Follow the lock's advertisements, then set up its entities."""
    monitor = LevelLockMonitor(hass, entry)
    entry.runtime_data = monitor
    entry.async_on_unload(monitor.async_start())
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    try:
        await async_credentials(hass, entry)
    except (KeyStoreError, ValueError, KeyError) as exc:
        # Following the lock's state doesn't need the key, so keep that running
        # and ask for a new sign-in to get lock and unlock back.
        _LOGGER.warning("%s can't be locked or unlocked until you sign in again: %s", entry.title, exc)
        entry.async_start_reauth(hass)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: LevelConfigEntry) -> bool:
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
