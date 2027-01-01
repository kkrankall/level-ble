"""Config flow: Level sign-in (with two-factor), keychain unlock, lock selection."""

from __future__ import annotations

import logging
from collections.abc import Awaitable
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import SOURCE_REAUTH, SOURCE_RECONFIGURE, ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_CODE, CONF_EMAIL, CONF_METHOD, CONF_PASSWORD
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    SelectSelector,
    SelectSelectorConfig,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .account import iter_devices
from .api import TFA_METHODS, LevelAuthError, LevelCloud, LevelError, LevelTfaRequired
from .const import CONF_ACCOUNT_UUID, CONF_DEVICE, CONF_PRIVATE_KEY, DOMAIN
from .keychain import KeychainError, unlock_account
from .keystore import KeyStoreError, async_encrypt

_LOGGER = logging.getLogger(__name__)

CONF_RESEND = "resend"

STEP_USER_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_EMAIL): TextSelector(
            TextSelectorConfig(type=TextSelectorType.EMAIL, autocomplete="username")
        ),
        vol.Required(CONF_PASSWORD): TextSelector(
            TextSelectorConfig(type=TextSelectorType.PASSWORD, autocomplete="current-password")
        ),
    }
)
STEP_TFA_CODE_SCHEMA = vol.Schema(
    {
        vol.Optional(CONF_CODE): TextSelector(TextSelectorConfig(autocomplete="one-time-code")),
        vol.Optional(CONF_RESEND, default=False): bool,
    }
)


class LevelBleConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 2

    def __init__(self) -> None:
        # The password stays in memory only until the keychain is unlocked.
        self._cloud: LevelCloud | None = None
        self._email: str | None = None
        self._password: str | None = None
        self._private_key: bytes | None = None
        self._devices: list[dict] = []
        self._account_uuid: str | None = None
        self._contacts: dict[str, str] = {}
        self._tfa_method: str | None = None

    async def _async_error(self, call: Awaitable[Any]) -> str | None:
        """Run one sign-in step. Returns the form error to show, or None if it worked."""
        try:
            await call
        except LevelTfaRequired:
            raise
        except LevelAuthError:
            return "invalid_auth"
        except KeychainError as exc:
            _LOGGER.warning("Signed in to Level but could not unlock the keychain: %s", exc)
            return "keychain_failed"
        except LevelError as exc:
            _LOGGER.warning("Level sign-in failed: %s", exc)
            return "rate_limited" if exc.status == 429 else "cannot_connect"
        except Exception:
            _LOGGER.exception("Unexpected error during Level sign-in")
            return "unknown"
        return None

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            self._email = user_input[CONF_EMAIL].strip()
            self._password = user_input[CONF_PASSWORD]
            self._cloud = LevelCloud(
                async_get_clientsession(self.hass), email=self._email, password=self._password
            )
            try:
                error = await self._async_error(self._cloud.async_login())
            except LevelTfaRequired:
                return await self.async_step_tfa_method()
            error = error or await self._async_error(self._async_load_account())
            if error is None:
                return await self._async_signed_in()
            errors["base"] = error

        return self._show_user_form(errors)

    def _show_user_form(self, errors: dict[str, str]) -> ConfigFlowResult:
        email = self._email
        if email is None and self.source == SOURCE_REAUTH:
            email = self._get_reauth_entry().data.get(CONF_EMAIL)
        elif email is None and self.source == SOURCE_RECONFIGURE:
            email = self._get_reconfigure_entry().data.get(CONF_EMAIL)
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(STEP_USER_SCHEMA, {CONF_EMAIL: email or ""}),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        """The stored key can't be used any more: sign in again, keep the entities."""
        return await self.async_step_user()

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return await self.async_step_user()

    async def async_step_tfa_method(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Choose where Level sends the code."""
        errors: dict[str, str] = {}
        if user_input is not None:
            self._tfa_method = user_input[CONF_METHOD]
            error = await self._async_error(self._cloud.async_tfa_send(self._tfa_method))
            if error is None:
                return self._show_code_form({})
            errors["base"] = error
        else:
            try:
                self._contacts = await self._cloud.async_tfa_contacts()
            except LevelError as exc:
                _LOGGER.debug("Could not fetch the two-factor contacts: %s", exc)

        methods = [method for method in TFA_METHODS if method in self._contacts] or list(TFA_METHODS)
        return self.async_show_form(
            step_id="tfa_method",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_METHOD, default=methods[0]): SelectSelector(
                        SelectSelectorConfig(options=methods, translation_key="tfa_method")
                    )
                }
            ),
            description_placeholders={"contacts": ", ".join(self._contacts.values()) or "-"},
            errors=errors,
        )

    def _show_code_form(self, errors: dict[str, str]) -> ConfigFlowResult:
        return self.async_show_form(step_id="tfa_code", data_schema=STEP_TFA_CODE_SCHEMA, errors=errors)

    async def async_step_tfa_code(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Enter the code, or ask for another one."""
        if user_input is None:
            return self._show_code_form({})
        if user_input.get(CONF_RESEND):
            error = await self._async_error(self._cloud.async_tfa_send(self._tfa_method))
            return self._show_code_form({"base": error} if error else {})
        code = user_input.get(CONF_CODE, "").strip()
        if not code:
            return self._show_code_form({CONF_CODE: "invalid_code"})
        try:
            await self._cloud.async_tfa_confirm(code)
        except LevelError as exc:
            # Level's answer to a wrong code isn't known, so any "your request is
            # wrong" answer counts as one. Too many tries (429) and server
            # trouble get their own message.
            if exc.status is not None and 400 <= exc.status < 500 and exc.status != 429:
                return self._show_code_form({CONF_CODE: "invalid_code"})
            _LOGGER.warning("Level two-factor sign-in failed: %s", exc)
            return self._show_code_form({"base": "rate_limited" if exc.status == 429 else "cannot_connect"})
        error = await self._async_error(self._async_load_account())
        if error is not None:
            # The code is used up, so start again from the sign-in form.
            return self._show_user_form({"base": error})
        return await self._async_signed_in()

    async def _async_load_account(self) -> None:
        """Fetch the account and unlock its key with the password."""
        account = await self._cloud.async_account()
        self._private_key, keychain = await self.hass.async_add_executor_job(
            unlock_account, account, self._password
        )
        # The lock list may live in the REST payload or in the decrypted keychain.
        self._devices = iter_devices(account) or iter_devices(keychain)
        self._account_uuid = str(account.get("uuid") or "")

    async def _async_signed_in(self) -> ConfigFlowResult:
        self._password = None
        self._cloud = None  # it holds the password and the session token too
        if self.source in (SOURCE_REAUTH, SOURCE_RECONFIGURE):
            return await self._async_update_existing()
        if not self._devices:
            return self.async_abort(reason="no_devices")
        if len(self._devices) == 1:
            return await self._async_create(self._devices[0])
        return await self.async_step_device()

    async def async_step_device(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            chosen = next((d for d in self._devices if d["uuid"] == user_input[CONF_DEVICE]), None)
            if chosen is None:
                return self.async_abort(reason="unknown_device")
            return await self._async_create(chosen)

        configured = self._async_current_ids(include_ignore=False)
        options = {
            d["uuid"]: f"{d['name']} ({d['location']}) - {d.get('serial') or d['uuid']}"
            for d in self._devices
            if d["uuid"] not in configured
        }
        if not options:
            return self.async_abort(reason="already_configured")
        return self.async_show_form(
            step_id="device",
            data_schema=vol.Schema({vol.Required(CONF_DEVICE): vol.In(options)}),
        )

    async def _async_entry_data(self, device: dict) -> dict[str, Any]:
        """What gets stored: no password, no session token, and the key encrypted."""
        public_key = device.get("public_key")
        if isinstance(public_key, (bytes, bytearray)):
            public_key = bytes(public_key).hex()
        return {
            CONF_EMAIL: self._email,
            CONF_PRIVATE_KEY: await async_encrypt(self.hass, self._private_key, device["uuid"]),
            CONF_ACCOUNT_UUID: self._account_uuid or None,
            CONF_DEVICE: {
                "uuid": device["uuid"],
                "name": device["name"],
                "ble_name": device.get("ble_name"),
                "location": device["location"],
                "product": str(device.get("product") or ""),
                "serial": device.get("serial"),
                "public_key": public_key,
                "bolt_state": str(device.get("bolt_state") or ""),
            },
        }

    async def _async_create(self, device: dict) -> ConfigFlowResult:
        await self.async_set_unique_id(device["uuid"])
        self._abort_if_unique_id_configured()
        try:
            data = await self._async_entry_data(device)
        except KeyStoreError as exc:
            _LOGGER.error("Could not store the Level account key safely: %s", exc)
            return self.async_abort(reason="key_store_failed")
        return self.async_create_entry(title=device["name"], data=data)

    async def _async_update_existing(self) -> ConfigFlowResult:
        """Put the new sign-in into the entry it was started from."""
        entry = self._get_reauth_entry() if self.source == SOURCE_REAUTH else self._get_reconfigure_entry()
        device = next((d for d in self._devices if d["uuid"] == entry.unique_id), None)
        if device is None:
            return self.async_abort(reason="wrong_account")
        try:
            data = await self._async_entry_data(device)
        except KeyStoreError as exc:
            _LOGGER.error("Could not store the Level account key safely: %s", exc)
            return self.async_abort(reason="key_store_failed")
        return self.async_update_reload_and_abort(entry, data=data)
