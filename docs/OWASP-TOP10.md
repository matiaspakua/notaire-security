# OWASP Top 10 2021 — Notaire mapping

Use case: **CU78**. Engineering map for the 2026-12-06 review. Not a
certification. The product copy lives at
`docs/200-architecture/206-security/OWASP-TOP10.md`. This file is the fleet
copy and it names the test that checks the control.

| ID | Risk | Control | Verification | Gap |
|----|------|---------|--------------|-----|
| A01 Broken access control | Admin role on admin paths and admin writes. Module grants. Escribano is `ROLE_NOTARY` | `SecurityAndCorsConfig`, `RoleModuleAuthorizationFilter` (#1683), `UserAuthorityResolver` (#1638) | Probe `ROLE-NOTARY` and `ANON-OBJECT`. Product issue #2006 asks for a table-driven module matrix and is still open | Intra-office IDOR is accepted (SR-11, ADR-029) |
| A02 Cryptographic failures | BCrypt cost 12. JWT HMAC with a secret of at least 32 bytes. TOTP secret encrypted with AES-GCM | `PasswordEncoder`, `JwtTokenService`, `AesGcmSecretCipherAdapter` | `HTTPS-TLS-RUNBOOK.md` for deploy-time TLS | Production certificates are not in git. ASVS 2.4.5 (HSM pepper) is not implemented |
| A03 Injection | Parameterized JPA | `SQL-INJECTION-PREVENTION.md`, `INPUT-VALIDATION-STRATEGY.md` | Semgrep does not claim to be a SQL scanner. The known native queries are not string-concatenated predicates | None recorded in Java query construction |
| A04 Insecure design | STRIDE register SR-11..SR-18 and LINDDUN LD-1..LD-9 | `docs/THREAT-MODEL.md` and the product `system.stride.yml` | Catalog `SEC-TM-01` checks the product model still names STRIDE, LINDDUN, SR-11, and LD-1 | LD-4, LD-5, and LD-9 remain Open on the product register |
| A05 Security misconfiguration | Production compose does not publish PostgreSQL. Swagger denied in production. Security headers on the frontend. CORS wildcard refused in production | `docker-compose.prod.yml`, `SecurityAndCorsConfig`, frontend header tests | Catalog `SEC-IAC-01` (Trivy misconfig, blocks on HIGH and CRITICAL). Probe `CORS-DENY`, `HEADERS-FRONTEND` | Actuator basic auth is guarded by `ProductionCredentialsGuard` (#1639). CodeQL does not fail the release on findings (#2011, owner decision) |
| A06 Vulnerable and outdated components | Dependabot, Trivy, pinned images, cosign | `ci.yml`, `SEC-SCA-01`, `SEC-SBOM-01` | Trivy filesystem fails the local gate and the release job on fixed CRITICAL and HIGH | The blocking scan runs on a version tag or dispatch, not on `pull_request` (#2001, closed as a process choice) |
| A07 Identification and authentication failures | Lockout, generic login error, HttpOnly session, logout revocation, TOTP | `LoginAttemptService`, `TokenRevocationService`, `MfaLoginFlowIntegrationTest` | Probe `LOGIN-REJECT`, `JWT-REVOKE`, `MFA-SCOPED`, `COOKIE-HTTPONLY` | Lockout state is shared (SR-01, #1634). MFA enforcement defaults to OPTIONAL (#1640, SR-17). Absolute token life is 12 hours (ASVS 3.3.2). No idle timeout |
| A08 Software and data integrity failures | Secret scan, protected `main` desired state, cosign and CycloneDX on CD | `scan_secrets.py`, `rulesets/protect-main.desired.json`, `cd.yml` | `SEC-SEC-01`, `SEC-SBOM-01` | The live `protect-main` ruleset is still drifted (#2490, owner action). Audit rows are append-only (V47, #1636); there is no hash chain against a superuser |
| A09 Security logging and monitoring failures | Audit of writes and of `Person` reads. Login metrics. Grafana | `MONITORING.md`, `@AuditPersonalDataRead` (#1635) | `RequestLoggingFilterTest` | Reads other than `Person` are not an audit event (LD-9). External paging is not in this tree |
| A10 Server-side request forgery | No outbound HTTP client in the API threat model | `THREAT-MODEL-SYSTEM.md` assumption | Re-open the model if a caller-supplied URL is fetched | Not re-tested by sending a payload this cycle |

#267, the original mapping issue, is closed. Open gaps are the findings register.
