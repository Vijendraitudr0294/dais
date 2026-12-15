"""Minimal stdlib-only Python client for the dais-crypt EaaS HTTP API."""

from __future__ import annotations

import base64
import json
from typing import Any
import urllib.error
import urllib.parse
import urllib.request


class DaisCryptError(Exception):
    """Error returned by the dais-crypt service or HTTP transport."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(f"{code} (HTTP {status_code}): {message}")
        self.status_code = status_code
        self.code = code
        self.message = message


def _to_b64(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return base64.b64encode(raw).decode("ascii")


def _encode_key_name(key_name: str) -> str:
    if not key_name:
        raise ValueError("key_name must be a non-empty string")
    return urllib.parse.quote(key_name, safe="")


class DaisCryptClient:
    """HTTP client for dais-crypt using only the Python standard library."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8443",
        auth_token: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth_token = auth_token
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        authenticated: bool = True,
        receipt: bool = False,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers: dict[str, str] = {"Accept": "application/json"}
        data: bytes | None = None

        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        if authenticated and self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"

        if receipt:
            headers["X-Dais-Receipt"] = "true"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            code = "http_error"
            message = exc.reason or "request failed"
            try:
                parsed = json.loads(raw_err)
                if isinstance(parsed, dict):
                    code = str(parsed.get("error", code))
                    message = str(parsed.get("message", message))
            except json.JSONDecodeError:
                if raw_err:
                    message = raw_err
            raise DaisCryptError(exc.code, code, message) from None
        except urllib.error.URLError as exc:
            raise DaisCryptError(0, "transport_error", str(exc.reason)) from None

    def encrypt(
        self,
        key_name: str,
        plaintext: bytes | str,
        aad: bytes | str | None = None,
        *,
        receipt: bool = False,
    ) -> dict[str, Any]:
        """Encrypt plaintext under the named key."""
        payload: dict[str, Any] = {"plaintext": _to_b64(plaintext)}
        if aad is not None:
            payload["aad"] = _to_b64(aad)
        encoded_name = _encode_key_name(key_name)
        return self._request(
            "POST",
            f"/v1/keys/{encoded_name}/encrypt",
            payload,
            receipt=receipt,
        )

    def decrypt(
        self,
        key_name: str,
        ciphertext: str,
        nonce: str,
        *,
        key_version: int | None = None,
        aad: bytes | str | None = None,
        receipt: bool = False,
    ) -> dict[str, Any]:
        """Decrypt ciphertext and return a dict with decoded `plaintext` bytes."""
        payload: dict[str, Any] = {"ciphertext": ciphertext, "nonce": nonce}
        if key_version is not None:
            payload["key_version"] = key_version
        if aad is not None:
            payload["aad"] = _to_b64(aad)
        encoded_name = _encode_key_name(key_name)
        result = self._request(
            "POST",
            f"/v1/keys/{encoded_name}/decrypt",
            payload,
            receipt=receipt,
        )
        result["plaintext"] = base64.b64decode(result["plaintext"])
        return result

    def rotate(self, key_name: str, *, receipt: bool = False) -> dict[str, Any]:
        """Rotate the named key to a new active version."""
        encoded_name = _encode_key_name(key_name)
        return self._request(
            "POST",
            f"/v1/keys/{encoded_name}/rotate",
            {},
            receipt=receipt,
        )

    def key_metadata(self, key_name: str) -> dict[str, Any]:
        """Fetch non-secret metadata for the named key."""
        encoded_name = _encode_key_name(key_name)
        return self._request("GET", f"/v1/keys/{encoded_name}")

    def healthz(self) -> dict[str, Any]:
        """Check liveness status."""
        return self._request("GET", "/healthz", authenticated=False)

    def readyz(self) -> dict[str, Any]:
        """Check readiness status."""
        return self._request("GET", "/readyz", authenticated=False)
