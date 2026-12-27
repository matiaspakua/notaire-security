# Threat model — Notaire, fleet copy

Date: **2026-12-06**. Subject: Notaire `main` at
`74aff6cb64b43b329f8c816d9e62d9acbae10e8c`. Method: **STRIDE** for security
properties, with privacy left on the product LINDDUN rows `LD-1`..`LD-9`.
This file is kept in sync with `architecture/likec4/src/security.c4`. It does
not replace the product register
`docs/200-architecture/206-security/threat-model/system.stride.yml`
(assessed 2026-11-05). Status words below match that register. This review
did not promote a row without a new failing test.

This is not a pentest. No exploitation procedure is written here.

## Trust boundaries

LikeC4 element `trust` names four zones. The same four are in
`docs/200-architecture/206-security/diagrams/trust-boundaries.puml`.

| Zone | LikeC4 | What is trusted inside |
|------|--------|------------------------|
| Browser | `trust.browser` | Nothing. The UI JWT travels in the HttpOnly cookie `notaire-auth-token`. Login JSON still returns a bearer token for API clients (SR-12). |
| Office BFF | `trust.office` | Next.js terminates the cookie and forwards `/api/v1`. The browser script does not receive `BACKEND_URL`. |
| Authenticated API | `trust.api` | A signed, unexpired, non-revoked JWT, then the shared quota, then the module grant. One installation per notary office (ADR-029). |
| Notarial data | `trust.data` | PostgreSQL. The backend is the writer. The audit log is append-only. The ingress forwards only `/actuator/health` (SR-18). |

## Data flows

These are the relationships in `security.c4` and `views.c4`.

```mermaid
flowchart LR
  notary["Escribano"] --> browser["trust.browser"]
  browser -->|"HTTPS"| bff["Next.js BFF"]
  bff --> office["trust.office"]
  office -->|"cookie"| jwt["JwtAuthenticationFilter"]
  jwt -->|"valid and not revoked"| api["trust.api"]
  api --> quota["ApiRateLimitFilter"]
  quota --> grants["RoleModuleAuthorizationFilter"]
  grants --> data["trust.data"]
  data --> db[("PostgreSQL")]
  ingress["nginx ingress"] -->|"/actuator/health only"| actuator["actuator chain"]
```

Login, from `backend.c4`: `UserController` calls the MFA gate, which calls
lockout and, when a TOTP secret exists, the AES-GCM cipher. A session cookie
is set only after the password step or the second factor. Logout inserts
`revoked_tokens` and clears the cookie. Later requests consult that table
before the quota.

## Assets

| Asset | Classification | Examples |
|-------|----------------|----------|
| Credentials | Critical | BCrypt hash, JWT secret, TOTP secret, actuator password |
| Personal data | High | `Person` DNI, email, name |
| Notarial records | High | Deed, testimony, folio |
| Financial records | Medium | Budget and payment amounts, no card data |
| Audit trail | Medium | `audit_records`, management history |

Actors, from `landscape.c4`: escribano, gestor, administrador, operador, and
an anonymous caller. `X-Notaire-User` is not an identity.

## STRIDE

| ID | STRIDE | Asset | Status on the product register | Control named by LikeC4 |
|----|--------|-------|--------------------------------|-------------------------|
| SR-11 | Elevation of privilege | Person and deed | Accepted inside one office | `moduleAuthz`. Cross-notary access is a deployment property (ADR-029). |
| SR-12 | Spoofing | Session | Partial | HttpOnly cookie. API clients still receive a bearer token. |
| SR-13 | Tampering | Build | Partial | The release job prepares pinned Trivy and Semgrep, then the case catalog. SEC-IAC-01 blocks on HIGH and CRITICAL. Not on `pull_request` (#2001, closed). |
| SR-14 | Information disclosure | Repository | Partial | `scan_secrets.py`. Push protection is an admin setting. |
| SR-15 | Denial of service | API | Mitigated | Shared quota, 2000 requests / 60 seconds, `api_rate_windows` (#2010). |
| SR-16 | Elevation of privilege | Admin | Mitigated | `Escribano` maps to `ROLE_NOTARY` (#1638). |
| SR-17 | Spoofing | Session | Partial | TOTP gate. `notaire.mfa.policy` defaults to OPTIONAL (#1640, ADR-032). |
| SR-18 | Information disclosure | Operations endpoints | Mitigated | Ingress forwards only `/actuator/health` (#2487). |

`SR-07` (repudiation of writes) stays Mitigated on the product register.
`LD-4`, `LD-5`, and `LD-9` stay Open there. Counsel owns any statute reading
(`LD-5`). This fleet model does not add a privacy notice.

## Assumptions carried forward

No user-controlled outbound HTTP client was named in the product model, and
this review did not add one. Card data is not stored. A change that fetches a
caller-supplied URL reopens the model.
