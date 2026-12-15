"""Unit tests for dais_crypt.py using a local mock HTTP server."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest

from dais_crypt import DaisCryptClient, DaisCryptError


class _MockState:
    def __init__(self) -> None:
        self.ready = True
        self.version = 1
        self.encrypt_count = 0
        self.last_headers: dict[str, str] = {}
        self.last_body: dict[str, object] = {}


def _make_handler(state: _MockState) -> type[BaseHTTPRequestHandler]:
    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, object]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, object]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            return json.loads(raw)

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization")
            if auth != "Bearer test-token-only":
                self._send_json(401, {"error": "unauthorized", "message": "missing or invalid token"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "service": "dais-crypt", "version": "0.1.0"})
                return
            if self.path == "/readyz":
                if state.ready:
                    self._send_json(200, {"status": "ready", "provider": "local"})
                else:
                    self._send_json(503, {"error": "not_ready", "message": "provider unavailable"})
                return
            if self.path == "/v1/keys/app-key":
                if not self._check_auth():
                    return
                self._send_json(
                    200,
                    {
                        "key_name": "app-key",
                        "current_version": state.version,
                        "provider": "local",
                        "versions": [
                            {
                                "version": state.version,
                                "algorithm": "AES-256-GCM",
                                "encrypt_count": state.encrypt_count,
                                "max_encryptions": 1000,
                                "active": True,
                            }
                        ],
                    },
                )
                return
            self._send_json(404, {"error": "not_found", "message": "unknown path"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            state.last_headers = {k.lower(): v for k, v in self.headers.items()}
            state.last_body = self._read_json()
            want_receipt = state.last_headers.get("x-dais-receipt") == "true"

            if self.path == "/v1/keys/app-key/encrypt":
                state.encrypt_count += 1
                resp: dict[str, object] = {
                    "key_name": "app-key",
                    "key_version": state.version,
                    "algorithm": "AES-256-GCM",
                    "nonce": base64.b64encode(b"0123456789ab").decode("ascii"),
                    "ciphertext": state.last_body["plaintext"],
                }
                if want_receipt:
                    resp["receipt"] = {"id": "rcpt-1", "op": "encrypt"}
                self._send_json(200, resp)
                return

            if self.path == "/v1/keys/app-key/decrypt":
                resp = {
                    "key_name": "app-key",
                    "key_version": state.last_body.get("key_version", state.version),
                    "plaintext": state.last_body["ciphertext"],
                }
                if want_receipt:
                    resp["receipt"] = {"id": "rcpt-2", "op": "decrypt"}
                self._send_json(200, resp)
                return

            if self.path == "/v1/keys/app-key/rotate":
                prev = state.version
                state.version += 1
                resp = {
                    "key_name": "app-key",
                    "key_version": state.version,
                    "previous_version": prev,
                    "algorithm": "AES-256-GCM",
                }
                if want_receipt:
                    resp["receipt"] = {"id": "rcpt-3", "op": "rotate"}
                self._send_json(200, resp)
                return

            self._send_json(404, {"error": "not_found", "message": "unknown path"})

    return MockHandler


class TestDaisCryptClient(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.base_url = f"http://{host}:{port}"
        self.client = DaisCryptClient(self.base_url, auth_token="test-token-only")

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_healthz_and_readyz(self) -> None:
        self.assertEqual(self.client.healthz()["status"], "ok")
        self.assertEqual(self.client.readyz()["status"], "ready")

        self.state.ready = False
        with self.assertRaises(DaisCryptError) as ctx:
            self.client.readyz()
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.code, "not_ready")

    def test_encrypt_decrypt_rotate_and_metadata(self) -> None:
        enc = self.client.encrypt("app-key", b"hello dais", aad="ctx:1", receipt=True)
        self.assertEqual(enc["key_name"], "app-key")
        self.assertEqual(enc["key_version"], 1)
        self.assertEqual(enc["algorithm"], "AES-256-GCM")
        self.assertEqual(enc["receipt"], {"id": "rcpt-1", "op": "encrypt"})
        self.assertEqual(self.state.last_body["aad"], base64.b64encode(b"ctx:1").decode("ascii"))

        dec = self.client.decrypt(
            "app-key",
            enc["ciphertext"],
            enc["nonce"],
            key_version=enc["key_version"],
            aad="ctx:1",
            receipt=True,
        )
        self.assertEqual(dec["plaintext"], b"hello dais")
        self.assertEqual(dec["receipt"], {"id": "rcpt-2", "op": "decrypt"})

        rot = self.client.rotate("app-key", receipt=True)
        self.assertEqual(rot["previous_version"], 1)
        self.assertEqual(rot["key_version"], 2)
        self.assertEqual(rot["receipt"], {"id": "rcpt-3", "op": "rotate"})

        meta = self.client.key_metadata("app-key")
        self.assertEqual(meta["current_version"], 2)
        self.assertEqual(meta["provider"], "local")
        self.assertEqual(meta["versions"][0]["encrypt_count"], 1)

    def test_auth_error_is_raised_as_dais_crypt_error(self) -> None:
        unauth = DaisCryptClient(self.base_url)
        with self.assertRaises(DaisCryptError) as ctx:
            unauth.key_metadata("app-key")
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.code, "unauthorized")


if __name__ == "__main__":
    unittest.main()
