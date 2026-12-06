# Security assessment — 2026-12-06

Use case: **CU78**. Subject: Notaire `main` commit
`74aff6cb64b43b329f8c816d9e62d9acbae10e8c`. Fleet tree: this commit. This
assessment is not a pentest. Status words describe the controls and the tool
output below. They are not a claim that an attacker failed.

The gate report copied from the run is
[evidence/2026-12-06-report.json](evidence/2026-12-06-report.json). It was
generated at `2026-12-06T13:37:44Z`.

## What ran

| Piece | What was started | Result |
|-------|------------------|--------|
| PostgreSQL 16 | local server, database `notaire` | Flyway applied 55 migrations, schema at v55 |
| API | `backend-api-0.12.0.jar` on `127.0.0.1:8080`, `ENVIRONMENT=development`, `NOTAIRE_API_RATE_LIMIT_MAX=12`, `NOTAIRE_MFA_POLICY=OPTIONAL` | `GET /actuator/health` returned 200 before the gates |
| Frontend | `npm run dev` on `127.0.0.1:3000` after `npm ci` (686 packages) | Header probe below. It was not part of the 13:37 gate run |
| Docker, ZAP container, image scan | not started | `docker` is not installed on this VM |
| `draclab/ai_sdlc`, `draclab/repolens` | not cloned | `git ls-remote` returned "Repository not found" |
| CodeQL | not run | The workflow file is present. The local SAST tool is Semgrep |

Development credentials were the compose placeholders, only on this VM. They
are not repeated here.

## Gate summary

`python3 run_gates.py --repo <notaire> --profile local --base-url http://127.0.0.1:8080`

| Case | Status | Detail |
|------|--------|--------|
| SEC-TM-01 | PASS | evidence present |
| SEC-SEC-01 | PASS | no high-confidence secret |
| SEC-SAST-01 | PASS | semgrep clean; CodeQL workflow present |
| SEC-SCA-01 | PASS | trivy found no fixed CRITICAL/HIGH vulnerabilities |
| SEC-DAST-01 | PASS | baseline passed for `http://127.0.0.1:8080` |
| SEC-POL-01 | PASS | evidence present |
| SEC-SDLC-01 | PASS | evidence present |
| SEC-IAC-01 | PASS | trivy misconfig HIGH=0 CRITICAL=0 |
| SEC-SBOM-01 | PASS | CycloneDX components=810 |
| SEC-AUTH-01 | PASS | see the probe row below |

Summary in the report file: pass 10, fail 0, skip 0. Process exit 0.

`HEADERS-FRONTEND` inside that SEC-AUTH-01 run is **SKIP**, because
`NOTAIRE_PROBE_FRONTEND` was unset. `MFA-SCOPED` is **SKIP**: the seeded
admin has no confirmed enrolment, and the policy is OPTIONAL, so login
issued a session token instead of a challenge.

The other SEC-AUTH-01 checks in that run were PASS: `ANON-PEOPLE`,
`ANON-USERS`, `ANON-AUDIT`, `ANON-OBJECT`, `CORS-DENY`, `CORS-ALLOW`,
`LOGIN-REJECT`, `COOKIE-HTTPONLY`, `LOGIN-SESSION`, `ROLE-NOTARY`,
`JWT-REVOKE`, `RATE-LIMIT`.

`ROLE-NOTARY` created an `ESCRIBANO` user and observed 403 on
`/api/v1/users` and `/api/v1/users/1`. `JWT-REVOKE` observed 401 or 403
after logout. `RATE-LIMIT` observed 429 inside the configured window of 12.

A later call, after Next.js answered, ran only the header check against
`http://127.0.0.1:3000/`: **PASS**, HTTP 200, with `Content-Security-Policy`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and
`Referrer-Policy: strict-origin-when-cross-origin`.

## Tools and dependency numbers

| Tool | Version | Output |
|------|---------|--------|
| Semgrep | 1.180.0 | Clean on the tree. The fixture scan is part of SEC-SAST-01 and found the planted finding (the case passes only when it does) |
| Trivy | 0.75.0 | Vulnerability DB version 2, `UpdatedAt` 2026-12-06 07:04:57Z, `DownloadedAt` 2026-12-06 13:34:34Z |
| Trivy vulnerability scan | same | `CreatedAt` 2026-12-06T13:38:07Z. Targets: `pom.xml`, `backend-api/pom.xml`, `frontend/package-lock.json`, `github-page/package-lock.json`. Vulnerabilities: 0 at every severity, without `--ignore-unfixed` |
| Trivy misconfig | same | HIGH 0, CRITICAL 0 in the gate. A second scan with no severity filter: 1 LOW, `frontend/Dockerfile` DS-0026 "No HEALTHCHECK defined" |
| CycloneDX | Trivy, spec 1.7 | 810 components, 635801 bytes, sha256 `08765c3bbb8cd6d614021944faa80abe66890a37d4ed6d107deda337f0f3ed07` |

The SBOM file is a scan of the other repository and is not committed here.
The hash is the check that this count came from that file.

## Module verify

`bash verify.sh` with this tree checked out as Notaire's `security/` submodule,
and the `infra` submodule present: **79 tests, 2 skipped**, exit 0. The
previous baseline was 76 tests, 2 skipped. The three new tests are the two
in `tests/test_authn_probe.py` and the one in `tests/test_cycle_docs.py`.
Run from the fleet repository alone, the same script reports 79 tests of
which 56 skip, because the adopter-only guards do not see a product tree.

## Unit tests

`mvn -pl backend-api test` for `TokenRevocationServiceTest`,
`JwtAuthenticationFilterTest`, `JwtScopedTokenTest`,
`UserLoginMfaControllerTest`, `ApiRequestQuotaTest`,
`ApiRateLimitFilter429LogTest`, `LoginMfaPolicyTest`, `MfaControllerTest`:

Tests run: **56**. Failures: **0**. Errors: **0**. Skipped: **0**.

`MfaLoginFlowIntegrationTest` was not in that set. It needs the Spring
context and was not executed in this run.

## Findings from this run

No CRITICAL or HIGH vulnerability and no HIGH or CRITICAL misconfiguration.
Open rows are the register: #1640 (MFA policy still OPTIONAL), #2006
(product authorization matrix), #2011 (owner decision on CodeQL), #2490
(owner action on `protect-main`), #2547 (24 hour session), #2548 (DS-0026).
None of those was patched in Notaire in this cycle. The product preflight
could not be finished: `framework/ai-sdlc` is a `draclab` submodule and is
not readable, and `bash workspace/sdlc/preflight.sh --full` calls it. The
submodule pin was therefore not pushed.

OWASP ZAP was not run. The local DAST that the catalog executes,
`dast_baseline.py`, passed. An image scan was not run, for the same reason
Docker is absent.

## Architecture check

The fleet model in [THREAT-MODEL.md](THREAT-MODEL.md) names the four LikeC4
zones in `architecture/likec4/src/security.c4` (`trust.browser`,
`trust.office`, `trust.api`, `trust.data`) and SR-11 through SR-18. Status
words match `system.stride.yml` assessed 2026-11-05. This run did not change
a product STRIDE status.
