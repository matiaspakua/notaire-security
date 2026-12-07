# Findings register

Use case: **CU78**. SLA days are `policy/security-policy.yml`: critical 7,
high 30, medium 90, low 180. The clock starts on the issue `created_at` date,
or on 2026-12-06 when this review opened the row. Severity uses the GitHub
`priority:*` label when the issue has one. Otherwise the rubric in
`SECURITY-PLAN.md` is named in the row.

Status values: **Open**, **Accepted**, **Mitigated**. Owner **skip** means
this team did not change the system because the issue is an owner decision
or an owner-only repository action.

| ID | Severity | Status | Opened | SLA due | Owner | Evidence |
|----|----------|--------|--------|---------|-------|----------|
| F-1640 | Medium (`priority:medium`) | Open | 2026-10-13 | 2027-01-11 | notaire | [#1640](https://github.com/matiaspakua/notaire/issues/1640). TOTP enrolment and the login challenge exist (SR-17, ADR-032). `notaire.mfa.policy` still defaults to OPTIONAL, so ADMIN and NOTARY are not required to enrol. The default was not changed: existing installations are documented to keep working, and the issue's acceptance criterion is still open |
| F-2006 | Low (rubric: test gap, control present) | Open | 2026-11-05 | 2027-05-04 | notaire | [#2006](https://github.com/matiaspakua/notaire/issues/2006). Module grants are enforced. The table-driven matrix is not in the product tests. The fleet probe covers anonymous object access and one Escribano denial of `/api/v1/users` when the API is running. It does not replace that matrix |
| F-2011 | Medium (rubric: scanner does not fail the release) | Open | 2026-11-05 | 2027-02-03 | owner, skip | [#2011](https://github.com/matiaspakua/notaire/issues/2011). CodeQL uploads SARIF and does not fail on findings. Not changed |
| F-2490 | High (`priority:high`) | Open | 2026-11-24 | 2026-12-24 | owner, skip | [#2490](https://github.com/matiaspakua/notaire/issues/2490). Live `protect-main` still requires status checks that do not run on a pull request. Applying the ruleset is an owner action. Not applied |
| F-SESSION-TTL | Low (rubric: standards gap, tokens already expire) | Mitigated | 2026-12-06 | 2027-06-04 | notaire | [#2547](https://github.com/matiaspakua/notaire/issues/2547). Absolute lifetime is 12 hours: `jwt.expiration-ms` default 43200000 and `auth.cookie.max-age-seconds` default 43200 seconds. No idle timeout was added. Product test `SessionLifetimeDefaultsTest` covers the defaults. Logout revocation still applies. CWE-613 |
| F-DS-0026 | Low (Trivy severity LOW) | Open | 2026-12-06 | 2027-06-04 | notaire | [#2548](https://github.com/matiaspakua/notaire/issues/2548). Trivy 0.75.0 misconfig: `frontend/Dockerfile` DS-0026 "No HEALTHCHECK defined". HIGH and CRITICAL misconfig counts were 0. Not patched here |

The 2026-12-06 scanners did not open a CRITICAL or HIGH row. Counts, the
probe, and the one LOW misconfiguration are in
[ASSESSMENT-2026-12-06.md](ASSESSMENT-2026-12-06.md). A row moves to
Mitigated only when the regression test named on the issue has been seen to
fail and then pass.

Within SLA on 2026-12-06: F-1640 (36 days left), F-2006, F-2011, F-2490
(18 days left). F-SESSION-TTL is Mitigated. No row in this table is past its SLA date.
