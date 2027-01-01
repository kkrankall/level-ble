"""Follow one lock's advertisements: live state, battery, firmware, signal strength.

The state broadcast rides in the lock's scan response, which a Bluetooth proxy
only hears while it scans actively. Home Assistant's proxies listen passively
most of the time, so without asking, the state can stay hours old while the
lock still looks online. Two things ask for an active scan:

- the lock's HomeKit advertisement changing. It is heard passively, and holds a
  counter that goes up when the lock's state changes;
- a regular check, for locks that aren't in HomeKit and for missed changes.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from uuid import UUID

from homeassistant.components import bluetooth
from homeassistant.components.bluetooth import (
    BluetoothCallbackMatcher,
    BluetoothChange,
    BluetoothScanningMode,
    BluetoothServiceInfoBleak,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.util import dt as dt_util

from .broadcast import LockBroadcast, decode_broadcast
from .const import CONF_DEVICE, DOMAIN, UUID_LEVEL_ADVERTISEMENT
from .discovery import async_find_lock

_LOGGER = logging.getLogger(__name__)

# Home Assistant only passes on advertisements whose data changed, so the
# signal strength is also read from its latest advertisement on this interval.
RSSI_INTERVAL = timedelta(seconds=60)

APPLE_COMPANY_ID = 76
HOMEKIT_ADVERTISEMENT = 0x06  # first byte of Apple's manufacturer data
SCAN_INTERVAL = 120  # seconds between regular active scans for this lock
SCAN_DURATION = 10  # seconds
# The first broadcast can be one Home Assistant saved hours ago. A change this
# soon after it says nothing about when the lock moved.
SETTLE_TIME = 180  # seconds


class LevelLockMonitor:
    """Decodes this lock's state broadcasts and tells the entities when they change."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.hass = hass
        self.entry_id = entry.entry_id
        self.device: dict = entry.data[CONF_DEVICE]
        self.lock_uuid = UUID(str(self.device["uuid"]))
        self.address: str | None = None
        self.broadcast: LockBroadcast | None = None
        self.rssi: int | None = None
        self.available = False
        # When the lock last moved: by its own clock or, if it says that isn't
        # set, when Home Assistant noticed.
        self.operated_at: datetime | None = None
        self._homekit: bytes | None = None
        self._heard_since = 0.0
        self._cancel_scans: CALLBACK_TYPE | None = None
        self._listeners: list[Callable[[], None]] = []
        self._cancel_unavailable: CALLBACK_TYPE | None = None

    @property
    def firmware(self) -> str | None:
        return self.broadcast.firmware if self.broadcast else None

    @callback
    def async_add_listener(self, update: Callable[[], None]) -> CALLBACK_TYPE:
        self._listeners.append(update)

        @callback
        def remove() -> None:
            self._listeners.remove(update)

        return remove

    @callback
    def _async_notify(self) -> None:
        for update in list(self._listeners):
            update()

    @callback
    def async_start(self) -> CALLBACK_TYPE:
        """Start listening; the returned callback stops it."""
        cancels = [
            bluetooth.async_register_callback(
                self.hass,
                self._async_on_advertisement,
                BluetoothCallbackMatcher(service_data_uuid=UUID_LEVEL_ADVERTISEMENT, connectable=False),
                BluetoothScanningMode.PASSIVE,
            ),
            async_track_time_interval(self.hass, self._async_refresh_rssi, RSSI_INTERVAL),
        ]
        # Start from what Home Assistant has already seen, if the lock is in range.
        info = async_find_lock(self.hass, self.device)
        if info is not None:
            self._async_on_advertisement(info, BluetoothChange.ADVERTISEMENT)

        @callback
        def stop() -> None:
            for cancel in cancels:
                cancel()
            if self._cancel_unavailable is not None:
                self._cancel_unavailable()
                self._cancel_unavailable = None
            if self._cancel_scans is not None:
                self._cancel_scans()
                self._cancel_scans = None

        return stop

    @callback
    def _is_this_lock(self, info: BluetoothServiceInfoBleak) -> bool:
        if info.address == self.address:
            return True
        names = {name for name in (self.device.get("ble_name"), self.device.get("name")) if name}
        if info.name and info.name in names:
            return True
        found = async_find_lock(self.hass, self.device)
        return found is not None and found.address == info.address

    @callback
    def _async_on_advertisement(self, info: BluetoothServiceInfoBleak, change: BluetoothChange) -> None:
        data = (info.service_data or {}).get(UUID_LEVEL_ADVERTISEMENT)
        if data is None or not self._is_this_lock(info):
            return
        if info.address != self.address:
            self.address = info.address
            self._async_track_unavailable()
            self._heard_since = self.hass.loop.time()
            self._async_schedule_scans()
            self.async_request_scan()
        self._async_check_homekit(info)
        decoded = decode_broadcast(self.lock_uuid, data)
        if decoded is not None:
            if decoded.firmware != self.firmware:
                self._async_update_firmware(decoded.firmware)
            if decoded != self.broadcast:
                _LOGGER.debug("%s broadcast: %s", self.device.get("name"), decoded)
            self._async_update_operated_at(decoded)
            self.broadcast = decoded
        self.rssi = info.rssi
        self.available = True
        self._async_notify()

    @callback
    def _async_check_homekit(self, info: BluetoothServiceInfoBleak) -> None:
        """A changed HomeKit advertisement means the lock has something new to say."""
        data = (info.manufacturer_data or {}).get(APPLE_COMPANY_ID)
        if not data or data[0] != HOMEKIT_ADVERTISEMENT or data == self._homekit:
            return
        first = self._homekit is None
        self._homekit = data
        if not first:
            _LOGGER.debug("%s changed its HomeKit advertisement", self.device.get("name"))
            self.async_request_scan()

    @callback
    def async_request_scan(self) -> None:
        """Listen actively now. Home Assistant merges requests that overlap."""
        self.hass.async_create_background_task(
            bluetooth.async_request_active_scan(self.hass, SCAN_DURATION), "level_ble active scan"
        )

    @callback
    def _async_schedule_scans(self) -> None:
        if self._cancel_scans is not None:
            self._cancel_scans()
        # Registering with an address is what asks for regular active scans. The
        # advertisements themselves already arrive through async_start's callback.
        self._cancel_scans = bluetooth.async_register_callback(
            self.hass,
            lambda info, change: None,
            BluetoothCallbackMatcher(address=self.address, connectable=False),
            BluetoothScanningMode.ACTIVE,
            scan_interval=SCAN_INTERVAL,
            scan_duration=SCAN_DURATION,
        )

    @callback
    def _async_update_operated_at(self, decoded: LockBroadcast) -> None:
        if decoded.operated_at is not None:
            self.operated_at = decoded.operated_at
        elif self.broadcast is not None and decoded.sequence_id != self.broadcast.sequence_id:
            settled = self.hass.loop.time() - self._heard_since > SETTLE_TIME
            self.operated_at = dt_util.utcnow() if settled else None

    @callback
    def _async_track_unavailable(self) -> None:
        if self._cancel_unavailable is not None:
            self._cancel_unavailable()
        assert self.address is not None
        self._cancel_unavailable = bluetooth.async_track_unavailable(
            self.hass, self._async_on_unavailable, self.address, connectable=False
        )

    @callback
    def _async_on_unavailable(self, info: BluetoothServiceInfoBleak) -> None:
        self.available = False
        self._async_notify()

    @callback
    def _async_refresh_rssi(self, now: datetime) -> None:
        if not self.available or self.address is None:
            return
        info = bluetooth.async_last_service_info(self.hass, self.address, connectable=False)
        if info is not None and info.rssi != self.rssi:
            self.rssi = info.rssi
            self._async_notify()

    @callback
    def _async_update_firmware(self, firmware: str) -> None:
        registry = dr.async_get(self.hass)
        identifier = (DOMAIN, str(self.device["uuid"]))
        for device in dr.async_entries_for_config_entry(registry, self.entry_id):
            if identifier in device.identifiers and device.sw_version != firmware:
                registry.async_update_device(device.id, sw_version=firmware)
