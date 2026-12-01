# Assess the four-repository split (notaire-security: measured, not changed)

Issue: #NT-2 (factory intent NT-2; no GitHub issue exists for it, see the notaire record's Open questions)

## Why

Intent NT-2 audits the split of the Notaire system into four repositories (notaire, infrastructure,
notaire-security, notaire-testing) and publishes the result in notaire. notaire-security is one of the four:
the security gates and policies, a git submodule of notaire at `security/`. The full plan, with its checker, report, scenarios and tests, is the notaire change record
`notaire/.aisdlc/changes/repo-split-assessment.md`. This record covers only what NT-2 does in notaire-security.

Measured at base `654c7512cfb0`: `bash verify.sh` exits 0 standalone with skipped=56. The intent's author saw
skipped=2 when the same suite runs as part of notaire. A test that runs in only one of the two
modes is not checked in the other.

## What changes

- No product, test or workflow file of notaire-security changes. NT-2 reads notaire-security and measures it: its `bash verify.sh`
  output, its skip count in both modes, its pin in notaire (gitlink `security` → `654c7512cfb0`, equal to the base) and every path it references. The
  broken-path checker `notaire/workspace/sdlc/check-broken-paths.py --repo notaire-security=../notaire-security` scans it.
- The findings go into `notaire/docs/300-development/REPO-SPLIT-ASSESSMENT.md`, each with `file:line`
  and a child intent. Fixes belong to that child intent (NT-5 notaire-security), not to NT-2.
- This plan stage adds only this record and `.aisdlc/aisdlc.toml`, the minimal profile that makes
  `aisdlc gate plan` runnable here. The factory's setup could not scaffold it (`aisdlc init` ran without
  `--name`).

## Acceptance scenarios

1. WHEN `aisdlc gate plan` runs in notaire-security THEN it finds `.aisdlc/aisdlc.toml` and passes on this record.
2. WHEN NT-2 is delivered THEN `git diff 654c7512cfb0 -- . ':!.aisdlc'` in notaire-security is empty: nothing outside
   `.aisdlc/` changes.
3. WHEN `bash verify.sh` runs in notaire-security after NT-2 THEN it exits 0, as at the base, and the report records its
   exact command, output and skip count.
4. WHEN the report's skip table is read THEN notaire-security has a standalone count (56 at the base) and an
   as-submodule count (seen: 2), and every test that runs in only one mode is named.
5. WHEN the checker scans notaire-security THEN every finding in notaire-security appears in the report with `file:line` and maps to
   the notaire-security child intent or to `cross-repo-refs`, or it is a follow-up with a reason.

## Test plan

| Scenario | Proof | Where |
|---|---|---|
| 1 | `aisdlc gate plan` (plan gate, exit 0) | notaire-security |
| 2 | `git diff --stat 654c7512cfb0 -- . ':!.aisdlc'` is empty (review check) | notaire-security |
| 3 | `bash verify.sh` exits 0 (the repository's test command, unchanged) | notaire-security |
| 4 | `test_skip_table_has_both_modes_per_satellite` | `notaire/docs/tests/test_repo_split_assessment.py` |
| 5 | `test_every_finding_has_file_line_and_one_child_intent`, plus the checker tests in `notaire/workspace/tests/test_check_broken_paths.py` | notaire |

No new test lives in notaire-security, because NT-2 adds no behaviour here. The tests that prove scenarios 4 and 5 are
written first in notaire, as its record's test plan says.

## Traceability

| Item | Reference |
|---|---|
| Intent | NT-2 (factory), vault key `4af95565-NT-2` |
| Full plan | `notaire/.aisdlc/changes/repo-split-assessment.md` |
| Base commit | notaire-security `654c7512cfb0` |
| Pin in notaire | gitlink `security` → `654c7512cfb0`, equal to the base |
| Child intent for fixes | NT-5 notaire-security (mapping assumed until confirmed; see the notaire record) |
| Commits / PR / release | Filled by the factory at deliver. |
