# OWASP ASVS 4.0.3 Level 2 — Notaire controls

Use case: **CU78**. Standard: OWASP Application Security Verification Standard
4.0.3. Level 2 is the target. This table is an engineering map, not a
certificate. A row is **Met** only when the evidence column names a control
that is in the tree. **Partial** means the control exists and a named gap
remains. **Gap** means Level 2 asks for something this tree does not do.
Rows that were not reviewed are not listed and are not claimed.

The live authn probe is `authn_probe.py` (catalog `SEC-AUTH-01`). It runs
when `run_gates.py` is given `--base-url`. Numbers from a run belong in the
dated assessment, not in this table.

| ASVS | Requirement (short) | Verdict | Evidence |
|------|---------------------|---------|----------|
| 2.2.1 | Anti-automation. No more than 100 failed attempts per hour on one account | Met | `LoginAttemptService` defaults: 5 failures, lockout 900000 ms. `ApiRateLimitFilter` is a separate quota |
| 2.3.2 | User-provided authenticators such as U2F or FIDO | Gap | TOTP is implemented (ADR-032). WebAuthn is not |
| 2.4.1 | Passwords stored with a salted one-way KDF | Met | `BCryptPasswordEncoder(12)` in `SecurityAndCorsConfig` |
| 2.4.4 | bcrypt work factor at least 10 | Met | Cost 12, same class |
| 2.4.5 | Extra secret salt in an HSM | Gap | Not implemented. Not claimed |
| 2.5.4 | No shared or default accounts | Partial | `ProductionCredentialsGuard` refuses the default `admin` password in production. Development compose still seeds it |
| 2.5.6 | Recovery uses a secure mechanism such as TOTP | Partial | Recovery codes exist for TOTP enrolment. Password reset by email was not reviewed as a separate flow |
| 3.2.3 | Browser session tokens only in secured cookies or session storage | Partial | HttpOnly cookie. Login JSON still returns a bearer token (SR-12) |
| 3.2.4 | Session tokens from an approved algorithm | Met | `JwtTokenService` signs with the JJWT HMAC key. Secret length at least 32 bytes. The insecure default is refused at startup |
| 3.3.1 | Logout and expiry invalidate the session token | Met | `TokenRevocationService` persists `revoked_tokens`. `JwtAuthenticationFilter` rejects a revoked token. Probe check `JWT-REVOKE` |
| 3.3.2 | L2 re-authentication: 12 hours or 30 minutes idle | Met | `jwt.expiration-ms` default 43200000 (12 hours). Cookie `max-age` default 43200 seconds. No idle timeout. The 12 hour absolute lifetime meets this clause (#2547) |
| 3.3.4 | User can list and end other sessions | Gap | Logout revokes only the presented token |
| 3.4.1 | Cookie `Secure` | Partial | `auth.cookie.secure` defaults false. `docker-compose.prod.yml` defaults `COOKIE_SECURE` to true. `application-https.properties` sets it true |
| 3.4.2 | Cookie `HttpOnly` | Met | `AuthCookieService` sets `httpOnly(true)`. Probe check `COOKIE-HTTPONLY` |
| 3.4.3 | Cookie `SameSite` | Met | `sameSite("Lax")` in `AuthCookieService` |
| 3.4.4 | `__Host-` cookie prefix | Gap | Cookie name is `notaire-auth-token` |
| 3.5.3 | Stateless tokens resist tampering and replay | Partial | HMAC signature plus logout revocation. A stolen token works until expiry or logout |
| 4.1.1 | Access control enforced on a trusted service | Met | `SecurityAndCorsConfig` and `RoleModuleAuthorizationFilter` (#1683) |
| 4.1.3 | Least privilege | Partial | Module grants and `ROLE_NOTARY` for Escribano (SR-16). Intra-office object sharing is accepted (SR-11) |
| 4.1.5 | Access control fails closed | Met | Missing JWT is 401 (`apiAuthenticationEntryPoint`). A known user without the role is 403 |
| 4.2.1 | Sensitive APIs protected against IDOR | Partial | Anonymous object fetch is rejected (probe `ANON-OBJECT`). Cross-notary IDOR is excluded by one database per office. Inside the office, object sharing is accepted (SR-11, ADR-029). Not Met |
| 4.2.2 | Anti-CSRF on authenticated cookie functionality | Met | Double-submit via `csrf.spa()` for cookie clients. Bearer requests are ignored because they are not ambient credentials. Login and logout are the other ignores |
| 5.3.4 | Parameterized data queries | Met | JPA. `SQL-INJECTION-PREVENTION.md`. Native queries in tree are `nextval` and the quota upsert, not string-built predicates |
| 7.1.1 | Do not log credentials | Met | Semgrep rule `notaire-log-password-value`. `RequestLoggingFilter` omits query, headers, and body (#1463) |
| 7.1.3 | Log security-relevant events | Partial | Login failure metrics. `@AuditPersonalDataRead` is on `Person` reads. Testimony, folio, and submitted-document reads are not audited (LD-9) |
| 7.4.1 | Generic message on a security error | Met | API entry point returns "Unauthorized" / "Forbidden". DAST baseline fails a body that contains a stack trace |
| 9.1.1 | TLS for client connectivity, no insecure fallback | Partial | Production policy and `HTTPS-TLS-RUNBOOK.md`. This cycle did not scan a deployed listener |
| 9.1.2 | Only strong cipher suites | Gap | Not measured this cycle |
| 13.1.3 | API URLs do not carry session tokens | Met | Token is a header or a cookie, not a query parameter, in `RequestTokenResolver` usage from the JWT filter |
| 13.1.4 | Authorization at the URI and at the resource | Partial | URI and method rules are enforced. Resource-level IDOR inside one office is the SR-11 acceptance |
| 13.2.1 | HTTP methods match the caller's role | Met | Admin-only paths and admin write methods in `SecurityAndCorsConfig`. Probe `ROLE-NOTARY` |
| 13.2.3 | Cookie-authenticated REST protected from CSRF | Met | Same control as 4.2.2 |
| 14.2.1 | Components checked by a dependency checker | Met | Trivy filesystem, catalog `SEC-SCA-01`, `fail_on_findings` |
| 14.2.5 | SBOM of third-party libraries | Met | Catalog `SEC-SBOM-01` (CycloneDX). Release CD also attaches an SBOM |
| 14.4.3 | Content-Security-Policy | Partial | Frontend nonce CSP (`frontend/src/lib/csp.ts`, #1051). The API response is not the CSP carrier |
| 14.4.4 | `X-Content-Type-Options: nosniff` | Partial | Frontend unit test `next-config-security-headers.test.ts`. API header measured only by a live probe |
| 14.4.5 | HSTS | Partial | Frontend test expects `Strict-Transport-Security`. Production TLS is deploy-time |
| 14.4.6 | Referrer-Policy | Met on the frontend | `strict-origin-when-cross-origin` (#2005), same unit test |
| 14.4.7 | Framing denied by default | Met on the frontend | `X-Frame-Options: DENY`, same unit test. Probe `HEADERS-FRONTEND` |
| 14.5.3 | CORS allow-list, no `null` origin | Met | `cors.allowed-origins` defaults to localhost ports. Production startup throws if the origin or header list is `*`. Probe `CORS-DENY` and `CORS-ALLOW` |

Level 2 items not in this table were not given a verdict.
