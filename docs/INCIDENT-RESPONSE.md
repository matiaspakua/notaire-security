# Incident response

Use case: **CU78**, with the operational note CU77. This runbook is how the
security fleet expects a confirmed incident to be handled. It is not a
statute and it does not describe how to break in.

## Severity

| Level | Examples |
|-------|----------|
| 1 | Credential or notarial data exposed outside the office; a revoked token still works; production database reachable from the internet |
| 2 | Admin path reachable by Escribano; MFA challenge token accepted as a session; secret committed to git |
| 3 | Scanner CRITICAL/HIGH on a release artifact; missing security header on the frontend; CORS allow-list wider than the configured origins |
| 4 | Documentation drift, a single failed login, a low test gap |

## Roles

| Role | Does |
|------|------|
| Oficial de Seguridad | Declares the level, owns the timeline, accepts residual risk |
| Development | Patches the control, adds the regression test, does not weaken a neighboring control to ship the patch |
| Operations | Rotates the secret named in [SECRET-ROTATION.md](SECRET-ROTATION.md), preserves logs, restarts the affected service |
| Owner | Applies repository protection (#2490) and any production secret that is not in git |

## First hour

1. Write the start time, the level, and who is affected. Do not put a secret
   or a document body in the note.
2. Stop the bleeding with the smallest change that matches the level.
   Logout revocation is per token (`revoked_tokens`). A stolen signing key
   means rotate `JWT_SECRET` (every session ends). A published database port
   means close it. Do not turn off authentication to restore traffic.
3. Keep the evidence that already exists: API logs (method, path, status,
   duration), Prometheus login counters, and the audit table. Do not add a
   payload or a password to the ticket.
4. Tell the owner at level 1 or 2. External paging is not configured in this
   tree.

## After

Record end time, who was affected, what failed, and what will change. That
note is the post-incident record. A code fix follows the product constitution:
an issue, a failing test, then the patch. The findings register row moves to
Mitigated only after that test has failed once and then passed.

## Drills

A drill uses the development compose, the development admin seeded by
`DataInitializer`, and `authn_probe.py`. It does not target a shared
environment. There is no standing authorization for an exploit tool.
