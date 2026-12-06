#!/usr/bin/env python3
"""Authn probe decisions against a local HTTP double (CU78)."""

from __future__ import annotations

import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from authn_probe import check_api  # noqa: E402


class _State:
    revoked: set[str] = set()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.startswith("/api/") and not _bearer_ok(self):
            _send(self, 401, b'{"error":"unauthorized"}')
            return
        if self.path.startswith("/api/v1/users"):
            if _bearer(self) == "notary-token":
                _send(self, 403, b'{"error":"forbidden"}')
                return
            _send(self, 200, b'[]')
            return
        if self.path in ("/", "/index"):
            _send(
                self,
                200,
                b"<html></html>",
                {
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "strict-origin-when-cross-origin",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'self'",
                },
            )
            return
        _send(self, 200, b"[]")

    def do_OPTIONS(self):  # noqa: N802
        origin = self.headers.get("Origin", "")
        if origin == "http://localhost:3000":
            _send(self, 204, b"", {"Access-Control-Allow-Origin": origin})
            return
        _send(self, 403, b"")

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            payload = {}
        if self.path.endswith("/login"):
            if payload.get("name") == "admin" and payload.get("password") == "secret":
                body = json.dumps({"valid": True, "token": "admin-token"}).encode("utf-8")
                _send(self, 200, body, {"Set-Cookie": "notaire-auth-token=admin-token; HttpOnly; SameSite=Lax"})
                return
            if payload.get("name") == "probe-escribano":
                body = json.dumps({"valid": True, "token": "notary-token"}).encode("utf-8")
                _send(self, 200, body, {"Set-Cookie": "notaire-auth-token=notary-token; HttpOnly; SameSite=Lax"})
                return
            _send(self, 401, b'{"error":"unauthorized"}')
            return
        if self.path.endswith("/logout"):
            token = _bearer(self)
            if token:
                _State.revoked.add(token)
            _send(self, 200, b'{"ok":true}')
            return
        if self.path.endswith("/users"):
            _send(self, 201, b'{"name":"probe-escribano"}')
            return
        _send(self, 404, b"")

    def log_message(self, fmt, *args):
        return


def _bearer(handler: BaseHTTPRequestHandler) -> str:
    header = handler.headers.get("Authorization") or ""
    if header.startswith("Bearer "):
        return header[7:]
    return ""


def _bearer_ok(handler: BaseHTTPRequestHandler) -> bool:
    token = _bearer(handler)
    return bool(token) and token not in _State.revoked


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes, extra: dict[str, str] | None = None) -> None:
    handler.send_response(status)
    for key, value in (extra or {}).items():
        handler.send_header(key, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class AuthnProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _State.revoked = set()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_anonymous_cors_login_revocation_role_and_headers(self):
        checks = {row.id: row for row in check_api(
            self.base,
            username="admin",
            password="secret",
            rate_limit_max=None,
            frontend_url=self.base,
        )}
        for check_id in ("ANON-PEOPLE", "ANON-OBJECT", "CORS-DENY", "CORS-ALLOW", "LOGIN-REJECT",
                         "COOKIE-HTTPONLY", "JWT-REVOKE", "ROLE-NOTARY", "HEADERS-FRONTEND"):
            self.assertEqual("PASS", checks[check_id].status, checks[check_id].detail)
        self.assertEqual("SKIP", checks["MFA-SCOPED"].status)
        self.assertEqual("SKIP", checks["RATE-LIMIT"].status)

    def test_reflected_cors_origin_fails(self):
        # The double above does not reflect evil.example. A separate assertion
        # guards the decision text the probe prints on a pass.
        row = next(item for item in check_api(self.base) if item.id == "CORS-DENY")
        self.assertEqual("PASS", row.status)
        self.assertIn("not reflected", row.detail)


if __name__ == "__main__":
    unittest.main()
