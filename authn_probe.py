#!/usr/bin/env python3
"""Live authentication and authorization checks against a running Notaire API.

CU78. This is not a penetration test and it does not include exploit steps.
Anonymous rejection, the CORS allow-list, login, JWT revocation, an admin
path versus an Escribano caller, an optional shared quota, and response
headers are observed and reported. Credentials are read from the caller.
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

STACK_TRACE = re.compile(r"java\.lang\.\w*Exception|\bat com\.licensis\.notaire\.")
EVIL_ORIGIN = "http://evil.example"
ALLOWED_ORIGIN = "http://localhost:3000"


@dataclass
class Check:
    id: str
    status: str
    detail: str


def _request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], list[str], str]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read(65536).decode("utf-8", "replace")
            cookies = response.headers.get_all("Set-Cookie") or []
            flat = {key.lower(): value for key, value in response.headers.items()}
            return response.status, flat, cookies, payload
    except urllib.error.HTTPError as error:
        payload = error.read(65536).decode("utf-8", "replace")
        cookies = error.headers.get_all("Set-Cookie") if error.headers else []
        flat = {key.lower(): value for key, value in (error.headers.items() if error.headers else [])}
        return error.code, flat, list(cookies or []), payload


class _Session:
    def __init__(self) -> None:
        self.anonymous_gets = 0


def _fail_if_trace(check_id: str, body: str, failures: list[Check]) -> None:
    if STACK_TRACE.search(body):
        failures.append(Check(check_id, "FAIL", "response body contains a stack trace"))


def _anonymous(session: _Session, base: str, path: str, check_id: str) -> Check:
    session.anonymous_gets += 1
    status, _headers, _cookies, body = _request(base + path)
    if STACK_TRACE.search(body):
        return Check(check_id, "FAIL", f"{path} body contains a stack trace")
    if status not in (401, 403):
        return Check(check_id, "FAIL", f"{path} returned {status}, expected 401 or 403")
    return Check(check_id, "PASS", f"{path} returned {status}")


def _cors(base: str, origin: str, check_id: str, *, expect_allow: bool) -> Check:
    status, headers, _cookies, body = _request(
        base + "/api/v1/people",
        method="OPTIONS",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    if STACK_TRACE.search(body):
        return Check(check_id, "FAIL", "CORS preflight body contains a stack trace")
    allow = headers.get("access-control-allow-origin", "")
    if expect_allow:
        if allow != origin:
            return Check(check_id, "FAIL", f"allow-origin is {allow!r}, expected {origin}")
        return Check(check_id, "PASS", f"allow-origin {allow} status {status}")
    if allow == origin or allow == "*":
        return Check(check_id, "FAIL", f"disallowed origin was reflected: {allow}")
    return Check(check_id, "PASS", f"disallowed origin not reflected (status {status})")


def _login(base: str, name: str, password: str) -> tuple[int, dict[str, str], list[str], str]:
    body = json.dumps({"name": name, "password": password}).encode("utf-8")
    return _request(
        base + "/api/v1/users/login",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=body,
    )


def _bearer_get(base: str, path: str, token: str) -> tuple[int, str]:
    status, _headers, _cookies, body = _request(
        base + path,
        headers={"Authorization": f"Bearer {token}"},
    )
    return status, body


def check_api(
    base_url: str,
    *,
    username: str | None = None,
    password: str | None = None,
    rate_limit_max: int | None = None,
    frontend_url: str | None = None,
    timeout: float = 10.0,
) -> list[Check]:
    """Return one row per check. PASS, FAIL, or SKIP. No exploit detail."""
    del timeout  # reserved so callers can pass it; urllib uses the default above
    base = base_url.rstrip("/")
    session = _Session()
    checks: list[Check] = []
    for check_id, path in (
        ("ANON-PEOPLE", "/api/v1/people"),
        ("ANON-USERS", "/api/v1/users"),
        ("ANON-AUDIT", "/api/v1/audit-log"),
        ("ANON-OBJECT", "/api/v1/people/1"),
    ):
        checks.append(_anonymous(session, base, path, check_id))
    checks.append(_cors(base, EVIL_ORIGIN, "CORS-DENY", expect_allow=False))
    checks.append(_cors(base, ALLOWED_ORIGIN, "CORS-ALLOW", expect_allow=True))

    bad_status, _bad_headers, _bad_cookies, bad_body = _login(base, "nobody-probe", "not-the-password")
    if STACK_TRACE.search(bad_body):
        checks.append(Check("LOGIN-REJECT", "FAIL", "rejected login body contains a stack trace"))
    else:
        try:
            bad_payload = json.loads(bad_body or "{}")
        except json.JSONDecodeError:
            bad_payload = {}
        # #577: a rejected login is HTTP 200 with valid=false, not a 401.
        rejected = bad_status == 401 or (bad_status == 200 and bad_payload.get("valid") is False and not bad_payload.get("token"))
        if rejected:
            checks.append(Check("LOGIN-REJECT", "PASS", f"unknown user returned {bad_status} without a token"))
        else:
            checks.append(Check("LOGIN-REJECT", "FAIL", f"unknown user returned {bad_status}"))

    if not username or not password:
        checks.append(Check("LOGIN-SESSION", "SKIP", "NOTAIRE_PROBE_USER is unset"))
        checks.append(Check("JWT-REVOKE", "SKIP", "no session to revoke"))
        checks.append(Check("ROLE-NOTARY", "SKIP", "no admin session to create a notary"))
        checks.append(Check("MFA-SCOPED", "SKIP", "no login response to inspect"))
    else:
        status, headers, cookies, body = _login(base, username, password)
        if STACK_TRACE.search(body):
            checks.append(Check("LOGIN-SESSION", "FAIL", "login body contains a stack trace"))
        elif status != 200:
            checks.append(Check("LOGIN-SESSION", "FAIL", f"login returned {status}"))
            checks.append(Check("JWT-REVOKE", "SKIP", "login did not return a session"))
            checks.append(Check("ROLE-NOTARY", "SKIP", "login did not return a session"))
            checks.append(Check("MFA-SCOPED", "SKIP", "login did not return a session"))
        else:
            cookie = " ".join(cookies)
            if "httponly" not in cookie.lower():
                checks.append(Check("COOKIE-HTTPONLY", "FAIL", "login Set-Cookie has no HttpOnly"))
            else:
                checks.append(Check("COOKIE-HTTPONLY", "PASS", "login Set-Cookie is HttpOnly"))
            try:
                payload = json.loads(body or "{}")
            except json.JSONDecodeError:
                payload = {}
            if payload.get("mfaRequired") is True or payload.get("mfaEnrollmentRequired") is True:
                challenge = str(payload.get("mfaToken") or "")
                used, used_body = _bearer_get(base, "/api/v1/people", challenge) if challenge else (0, "")
                if challenge and used in (401, 403) and not STACK_TRACE.search(used_body):
                    checks.append(Check("MFA-SCOPED", "PASS", f"challenge token on /api/v1/people returned {used}"))
                else:
                    checks.append(Check("MFA-SCOPED", "FAIL", f"challenge token returned {used}"))
                checks.append(Check("LOGIN-SESSION", "SKIP", "server required MFA; session checks need a completed second factor"))
                checks.append(Check("JWT-REVOKE", "SKIP", "no session token"))
                checks.append(Check("ROLE-NOTARY", "SKIP", "no session token"))
            else:
                token = str(payload.get("token") or "")
                if not token:
                    checks.append(Check("LOGIN-SESSION", "FAIL", "login JSON has no token"))
                    checks.append(Check("JWT-REVOKE", "SKIP", "no token"))
                    checks.append(Check("ROLE-NOTARY", "SKIP", "no token"))
                    checks.append(Check("MFA-SCOPED", "SKIP", "no challenge was issued"))
                else:
                    checks.append(Check("MFA-SCOPED", "SKIP", "seeded user has no confirmed enrolment; policy did not challenge"))
                    people_status, people_body = _bearer_get(base, "/api/v1/people", token)
                    users_status, users_body = _bearer_get(base, "/api/v1/users", token)
                    if STACK_TRACE.search(people_body) or STACK_TRACE.search(users_body):
                        checks.append(Check("LOGIN-SESSION", "FAIL", "authenticated body contains a stack trace"))
                    elif people_status == 401 or users_status == 401:
                        checks.append(Check("LOGIN-SESSION", "FAIL", f"people={people_status} users={users_status}"))
                    else:
                        checks.append(Check("LOGIN-SESSION", "PASS", f"people={people_status} users={users_status}"))
                    checks.extend(_notary_checks(base, token))
                    _request(
                        base + "/api/v1/users/logout",
                        method="POST",
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    revoked_status, revoked_body = _bearer_get(base, "/api/v1/people", token)
                    if STACK_TRACE.search(revoked_body):
                        checks.append(Check("JWT-REVOKE", "FAIL", "revoked call body contains a stack trace"))
                    elif revoked_status not in (401, 403):
                        checks.append(Check("JWT-REVOKE", "FAIL", f"revoked token returned {revoked_status}"))
                    else:
                        checks.append(Check("JWT-REVOKE", "PASS", f"revoked token returned {revoked_status}"))

    if rate_limit_max is None:
        checks.append(Check("RATE-LIMIT", "SKIP", "NOTAIRE_PROBE_RATE_MAX is unset"))
    else:
        checks.append(_rate_limit(session, base, rate_limit_max))

    if frontend_url:
        checks.append(_frontend_headers(frontend_url.rstrip("/")))
    else:
        checks.append(Check("HEADERS-FRONTEND", "SKIP", "NOTAIRE_PROBE_FRONTEND is unset"))
    return checks


def _notary_checks(base: str, admin_token: str) -> list[Check]:
    created = json.dumps(
        {"name": "probe-escribano", "password": "probe-escribano-password", "type": "ESCRIBANO", "active": True}
    ).encode("utf-8")
    status, _headers, _cookies, body = _request(
        base + "/api/v1/users",
        method="POST",
        headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"},
        body=created,
    )
    if status not in (201, 409):
        return [Check("ROLE-NOTARY", "FAIL", f"create ESCRIBANO returned {status}")]
    login_status, _login_headers, _login_cookies, login_body = _login(
        base, "probe-escribano", "probe-escribano-password"
    )
    if login_status != 200:
        return [Check("ROLE-NOTARY", "FAIL", f"notary login returned {login_status}")]
    try:
        token = str(json.loads(login_body or "{}").get("token") or "")
    except json.JSONDecodeError:
        token = ""
    if not token:
        return [Check("ROLE-NOTARY", "FAIL", "notary login JSON has no token")]
    users_status, users_body = _bearer_get(base, "/api/v1/users", token)
    object_status, object_body = _bearer_get(base, "/api/v1/users/1", token)
    if STACK_TRACE.search(users_body) or STACK_TRACE.search(object_body):
        return [Check("ROLE-NOTARY", "FAIL", "notary response contains a stack trace")]
    if users_status != 403 or object_status != 403:
        return [Check("ROLE-NOTARY", "FAIL", f"users={users_status} users/1={object_status}, expected 403")]
    return [Check("ROLE-NOTARY", "PASS", "ESCRIBANO received 403 on /api/v1/users and /api/v1/users/1")]


def _rate_limit(session: _Session, base: str, maximum: int) -> Check:
    if maximum < 1:
        return Check("RATE-LIMIT", "FAIL", "rate max must be positive")
    needed = maximum - session.anonymous_gets + 1
    saw_429 = False
    last = 0
    for _ in range(max(needed, 1)):
        session.anonymous_gets += 1
        last, _headers, _cookies, body = _request(base + "/api/v1/roles")
        if STACK_TRACE.search(body):
            return Check("RATE-LIMIT", "FAIL", "rate-limit body contains a stack trace")
        if last == 429:
            saw_429 = True
            break
    if not saw_429:
        return Check("RATE-LIMIT", "FAIL", f"no 429 after {session.anonymous_gets} anonymous GETs (last {last})")
    return Check("RATE-LIMIT", "PASS", f"429 after {session.anonymous_gets} anonymous GETs")


def _frontend_headers(url: str) -> Check:
    try:
        status, headers, _cookies, body = _request(url + "/")
    except Exception as error:  # noqa: BLE001 — the probe reports the cause
        return Check("HEADERS-FRONTEND", "FAIL", f"frontend request failed: {error.__class__.__name__}")
    if STACK_TRACE.search(body):
        return Check("HEADERS-FRONTEND", "FAIL", "frontend body contains a stack trace")
    required = {
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "x-content-type-options": "nosniff",
    }
    missing = [name for name, value in required.items() if headers.get(name, "").lower() != value.lower()]
    if "content-security-policy" not in headers:
        missing.append("content-security-policy")
    if missing:
        return Check("HEADERS-FRONTEND", "FAIL", f"status {status}; missing or different: {', '.join(missing)}")
    return Check("HEADERS-FRONTEND", "PASS", f"status {status}; CSP, nosniff, DENY, Referrer-Policy present")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Notaire authn/authz probe")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--username", default=None)
    parser.add_argument("--password", default=None)
    parser.add_argument("--rate-limit-max", type=int, default=None)
    parser.add_argument("--frontend-url", default=None)
    args = parser.parse_args(argv)
    checks = check_api(
        args.base_url,
        username=args.username,
        password=args.password,
        rate_limit_max=args.rate_limit_max,
        frontend_url=args.frontend_url,
    )
    failed = False
    for check in checks:
        print(f"{check.status:4} {check.id} {check.detail}")
        if check.status == "FAIL":
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
