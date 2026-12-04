# Make notaire-testing standalone, documented, verified, and agent-ready (notaire-security share)

Issue: #NT-6 (factory intent NT-6; there is no GitHub issue for it)

## Why

NT-6 makes the `notaire-testing` repository standalone, documented, verified and agent-ready. The full plan
is `notaire-testing/.aisdlc/changes/notaire-testing-standalone.md`, and a copy is in
`notaire/.aisdlc/changes/`. This record exists only because the factory runs `aisdlc gate plan` in every
repository of the line, and notaire-security had no AI-SDLC profile on this base.

## What changes

Nothing in notaire-security changes except this record and the minimal `.aisdlc/aisdlc.toml` profile (plus its
`.aisdlc/.gitignore`) that holds the plan gate.

## Acceptance scenarios

1. WHEN NT-6 is built THEN the notaire-security diff contains only `.aisdlc/**`.
2. WHEN `bash verify.sh` runs in notaire-security THEN it exits 0, as it does at the base.

## Test plan

| Scenario | Test | Level |
|---|---|---|
| 1 | `git diff --name-only <base> -- . ':!.aisdlc'` is empty (review check) | command |
| 2 | `bash verify.sh` (existing suite, unchanged) | command |

## Traceability

| Item | Reference |
|---|---|
| Intent | NT-6 (factory), vault key `4af95565-NT-6` |
| Full plan | `notaire-testing/.aisdlc/changes/notaire-testing-standalone.md` |
| Commits / PR | Filled by the factory at deliver |
