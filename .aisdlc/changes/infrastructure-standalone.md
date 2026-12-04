# Make infrastructure standalone, documented, verified, and agent-ready (notaire-security share)

Issue: #NT-4 (factory intent NT-4; there is no GitHub issue for it)

## Why

NT-4 makes the `infrastructure` repository standalone, documented and agent-ready. The full plan is in
`notaire/.aisdlc/changes/infrastructure-standalone.md` (copied to `infrastructure/.aisdlc/changes/`).
This record exists because the factory runs `aisdlc gate plan` in every repository of the line.

## What changes

Nothing in notaire-security except this record and the minimal `.aisdlc/aisdlc.toml` profile that holds the plan gate.

## Acceptance scenarios

1. WHEN NT-4 is built THEN the notaire-security diff contains only `.aisdlc/**`.
2. WHEN `bash verify.sh` runs in notaire-security THEN it exits 0, the same as at the base.

## Test plan

| Scenario | Test | Level |
|---|---|---|
| 1 | `git diff --name-only <base> -- . ':!.aisdlc'` is empty (review check) | command |
| 2 | `bash verify.sh` (existing suite, unchanged) | command |

## Traceability

| Item | Reference |
|---|---|
| Intent | NT-4 (factory), vault key `4af95565-NT-4` |
| Full plan | `notaire/.aisdlc/changes/infrastructure-standalone.md` |
| Commits / PR | Filled by the factory at deliver |
