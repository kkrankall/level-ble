"""Minimal async client for Level's mobile backend (api.level.co)."""

from __future__ import annotations

import json
from typing import Any

import aiohttp
from multidict import CIMultiDict

from .account import iter_devices, login_statuses
from .keychain import login_password, otp_hash

__all__ = ["LevelAuthError", "LevelCloud", "LevelError", "LevelTfaRequired", "iter_devices"]

API_BASE = "https://api.level.co"
REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=30)
USER_AGENT = "ha-level-ble/0.2"
TFA_METHODS = ("email", "phone")


class LevelError(Exception):
    """Base error. `status` is the HTTP status when Level answered with one."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class LevelAuthError(LevelError):
    """Credentials or token rejected."""


class LevelTfaRequired(LevelError):
    """Password accepted, but the account also needs a two-factor code.

    The client now holds the temporary token that the 2FA calls need.
    """


class LevelCloud:
    def __init__(
        self,
        session: aiohttp.ClientSession,
        *,
        email: str | None = None,
        password: str | None = None,
        token: str | None = None,
        base_url: str = API_BASE,
    ) -> None:
        self._session = session
        self._email = email
        self._password = password
        self._token = token
        self._base = base_url.rstrip("/")

    @property
    def token(self) -> str | None:
        return self._token

    async def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, Any, CIMultiDict[str]]:
        # Errors never include Level's reply: it can hold account details, and
        # these messages end up in the Home Assistant log.
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT, **(extra_headers or {})}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self._token:
            headers["AccessToken"] = self._token
        try:
            async with self._session.request(
                method,
                self._base + path,
                data=json.dumps(body) if body is not None else None,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            ) as resp:
                text = await resp.text()
                if resp.status in (401, 403):
                    raise LevelAuthError(f"{method} {path} rejected: HTTP {resp.status}", resp.status)
                if resp.status >= 400:
                    raise LevelError(f"{method} {path} failed: HTTP {resp.status}", resp.status)
                status = resp.status
                response_headers = CIMultiDict(resp.headers)
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise LevelError(f"{method} {path} failed: {exc!r}") from exc
        try:
            data = json.loads(text) if text.strip() else None
        except ValueError:
            raise LevelError(f"{method} {path} returned something other than JSON") from None
        return status, data, response_headers

    async def async_login(self) -> str:
        if not self._email or self._password is None:
            raise LevelAuthError("email and password are required")
        self._token = None
        # X-Allow-TFA is what the app sends: "this client can ask for a code".
        http_status, data, headers = await self._request(
            "POST",
            "/v2/login",
            body={"userID": self._email, "password": login_password(self._password)},
            extra_headers={"X-Allow-TFA": "1"},
        )
        statuses = login_statuses(data)
        token = headers.get("AccessToken")
        # A 2FA account gets HTTP 202 and a temporary token that only works for
        # the 2FA calls, so check for it before treating the token as a session.
        if http_status == 202 or any("tfa" in status.lower() for status in statuses):
            if not token:
                raise LevelError("Level asked for a two-factor code but sent no token to request it with")
            self._token = token
            raise LevelTfaRequired("account requires 2FA")
        if not token:
            raise LevelAuthError(f"login rejected (status={statuses})")
        self._token = token
        return token

    # Two-factor sign-in, as co.level.app 2.5.0.56 does it. Traced in the app by
    # dustyman145/ha-level-lock-cloud (MIT), docs/api/endpoints/2fa.md.

    async def async_tfa_contacts(self) -> dict[str, str]:
        """Where Level can send a code: {"email": ..., "phone": ...}, only those it names."""
        if self._password is None:
            raise LevelAuthError("password is required")
        _, data, _ = await self._request(
            "POST", "/v1/2fa/contacts", body={"hashed_password": login_password(self._password)}
        )
        if not isinstance(data, dict):
            return {}
        return {method: str(data[method]) for method in TFA_METHODS if data.get(method)}

    async def async_tfa_send(self, method: str) -> None:
        """Ask Level to send a code by "email" or "phone"."""
        if method not in TFA_METHODS:
            raise ValueError(f"unknown 2FA method {method!r}")
        await self._request("POST", "/v1/2fa/otp/send", body={"method": method})

    async def async_tfa_confirm(self, code: str) -> str:
        """Hand in the code. Returns the session token that replaces the temporary one."""
        _, _, headers = await self._request("POST", "/v1/2fa/confirm", body={"hash": otp_hash(code)})
        token = headers.get("AccessToken") or self._token
        if not token:
            raise LevelAuthError("no session to confirm")
        self._token = token
        return token

    async def async_account(self) -> dict:
        _, data, _ = await self._request("GET", "/v2/account/get")
        if not isinstance(data, dict):
            raise LevelError("unexpected account payload")
        return data
