# Security plan — Notaire

Use case: **CU78**. Owner: Oficial de Seguridad, named in
`policy/security-policy.yml`. This plan is the fleet's working cycle. It is
not a certification and it is not a pentest authorization.

Reviewed against Notaire `main` commit `74aff6cb64b43b329f8c816d9e62d9acbae10e8c`
on 2026-12-06. The architecture picture is
`architecture/likec4` (`src/security.c4`, `src/landscape.c4`, `src/backend.c4`).
The code-tied register stays in the product at
`docs/200-architecture/206-security/`. This repository keeps the plan, the
fleet STRIDE model, the control maps, the gate catalog, and the assessment.

## Scope

In scope: the browser, the Next.js BFF, `backend-api`, PostgreSQL, the
production ingress described in LikeC4, and the supply chain (source,
lockfiles, Dockerfiles, compose). Out of scope: `draclab/*` submodules (not
readable from this environment), an authorized exploit test, and any
production tenant.

## Method

1. Keep the STRIDE model aligned with the LikeC4 trust boundaries and data
   flows. Privacy rows stay LINDDUN, in the product register.
2. Map controls to OWASP ASVS 4.0.3 Level 2 and OWASP Top 10 2021. A row is
   met only when a file or a test is named.
3. Run the catalog in `cases/catalog.yml`: secrets, Semgrep, Trivy
   vulnerabilities, Trivy misconfiguration, CycloneDX SBOM, and the
   unauthenticated DAST baseline. With a running API, also run
   `authn_probe.py` (JWT revocation, MFA challenge scope, role denial,
   anonymous object access, CORS, optional quota, frontend headers).
4. Record findings with severity, status, and the SLA in the policy file.
   Fix a defect in Notaire when this team owns the code and the product
   preflight can pass. Otherwise file it on the owning repository.
5. Do not weaken a control, widen CORS, or skip a scanner to make a run green.
   Do not change repository protection. Issue **#2490** is an owner action.
   Issue **#2011** (whether CodeQL findings fail the release) is an owner
   decision and is not implemented here.

## Severity rubric

Use the GitHub `priority:*` label when the issue has one. Otherwise:

| Severity | When |
|----------|------|
| Critical | Unauthenticated compromise, or a fixed CRITICAL CVE in shipped code |
| High | Authentication or authorization bypass, a disclosed secret, a fixed HIGH CVE, or a repository control that blocks safe review |
| Medium | The control exists and a tracked residual risk remains |
| Low | A missing test or a standards gap while the control already behaves |

SLA, from `policy/security-policy.yml`: critical 7 days, high 30, medium 90,
low 180. The clock starts when the issue or the scanner result is visible.

## Cadence

Quarterly, and on any change that touches authentication, authorization,
personal data, secrets, dependencies, or a public endpoint. The previous
written assessment is 2026-11-05. This cycle is 2026-12-06.
