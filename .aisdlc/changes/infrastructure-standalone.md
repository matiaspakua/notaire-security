# Make infrastructure standalone, documented, verified, and agent-ready (notaire-security share)

Issue: #NT-4 (factory intent NT-4; there is no GitHub issue for it)

## Why

NT-4's earlier branch work provides the infrastructure standalone behavior. This correction preserves
infrastructure code and CI, and fixes the missing security-repository pre-push gate. The full plan is in
`notaire/.aisdlc/changes/infrastructure-standalone.md` and the copy in `infrastructure/.aisdlc/changes/`.

## What changes

Add a `pre-push` gate running `aisdlc change check` to `.aisdlc/aisdlc.toml`, retaining the existing plan gate.
Update this record to describe the gate. The verification suite and all infrastructure files remain unchanged.

## Acceptance scenarios

1. WHEN `aisdlc gate pre-push` runs in notaire-security THEN the `aisdlc change check` gate executes and exits 0,
   rather than returning exit 2 because no pre-push gates are declared.
2. WHEN `bash verify.sh` runs in notaire-security THEN it exits 0, the same as at the base.
3. WHEN the NT-4 correction is reviewed THEN infrastructure source and `infrastructure/.github/workflows/ci.yml`
   remain unchanged.

## Test plan

| Scenario | Test | Level |
|---|---|---|
| 1 | `aisdlc gate pre-push` (fails before this profile fix with “no gates declared”; succeeds after) | command |
| 2 | `bash verify.sh` (existing suite, unchanged) | command |
| 3 | Review diff against correction start; no infrastructure source or CI paths change | review |

## Traceability

| Item | Reference |
|---|---|
| Intent | NT-4 (factory), vault key `4af95565-NT-4` |
| Full plan | `notaire/.aisdlc/changes/infrastructure-standalone.md` |
| Commits / PR | Filled by the factory at deliver |
