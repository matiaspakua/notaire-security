# Make notaire-security standalone, documented, verified, and agent-ready

Issue: #NT-5 (factory intent; no GitHub issue number was supplied)

## Why

NT-2's assessment (`notaire/docs/300-development/REPO-SPLIT-ASSESSMENT.md`) assigns notaire-security to
NT-5. Its broken-path checker is `notaire/workspace/sdlc/check-broken-paths.py`. The baseline below was
measured at the base commits (notaire `f867dde6dccb`, notaire-security `654c7512cfb0`).

- **32 checker findings in notaire-security**, all `missing`. The command is in the Test plan.
  - `MODULE.md:6`: an adopter-relative `security/verify.sh` call.
  - `docs/*.md`: 31 findings.
    - 9 relative links into notaire's tree that do not exist here: `../../300-development/304-ai-sdlc-cloud/SECURITY-GATES.md`, `THREAT-MODEL-SYSTEM.md`, `OWASP-TOP10.md`,
      `diagrams/trust-boundaries.puml`, `threat-model/system.stride.yml`, `SQL-INJECTION-PREVENTION.md`,
      `../202-ADR/ADR-029-object-level-authorization.md`, `FLEET-ARCHITECTURE.md`.
    - Monorepo-relative calls: `security/run_gates.py`, `security/verify.sh`,
      `security/tools/ensure_local_tools.sh`, `security/tests/test_installation_isolation.py`,
      `workspace/sdlc/preflight.sh`, `workspace/sdlc/run_pipeline.sh`.

  Every link target exists in notaire at its base, under `docs/200-architecture/206-security/`,
  `docs/300-development/304-ai-sdlc-cloud/` and `docs/200-architecture/202-ADR/`.
- **`verify.sh` does not verify the whole product.**
  - It syntax-checks 2 of the 5 tracked shell scripts. `enable-gh-secure.sh`,
    `tools/ensure_local_tools.sh` and `verify.sh` itself are never checked.
  - It runs 9 of the 14 `tests/test_*.py` files. `test_katex_override`, `test_public_security_cadence`,
    `test_threat_dragon_model`, `test_threat_register` and `test_zap_dast_ratchet` (16 tests) never run.
  - Standalone it runs 76 tests and skips 56. `python3 -m unittest discover -s tests` finds 92 tests and
    skips 72.
- **As the `security/` submodule, `verify.sh` fails when notaire's `infra/` submodule is not
  initialised.** Measured with notaire-security copied into an uninitialised `notaire/security/`:
  - It exits 1.
  - `test_image_pins_and_dependabot` reports 1 failure and 2 `FileNotFoundError` on
    `infra/observability/docker-compose.yml`.
  - `test_security_policy` reports 2 errors and `test_security_gate_surface` reports 1 error.

  With `infra/` present, all 14 files pass. The only skips are semgrep not installed,
  `frontend/node_modules` absent, and `NOTAIRE_TESTING_ROOT` unset.
- **The adopter seam is undeclared and has three copies.**
  - `tests/_layout.py`, `run_gates.py:24-33` and `scan_secrets.py:20-29` each guess the adopter. Their
    rule is "the parent directory holds `docker-compose.yml`".
  - None of them honours `NOTAIRE_APP_ROOT`, which notaire-testing (`tests/_layout.py`, `verify.sh`)
    and infrastructure (NT-4) use. As a result, a standalone clone cannot run its adopter checks
    against a sibling notaire checkout.
- **Monorepo paths in scripts that break standalone.**
  - `tools/ensure_local_tools.sh:14-15` installs into `$(dirname)/../../security/.tools`, which is
    *outside* a standalone clone. Meanwhile `run_gates.py:116,123` looks for the tools in
    `<product>/.tools`, so a standalone install is never found.
  - `run_gates.py:184-186,229` excludes `security/semgrep/fixtures` and `security/.tools` relative to
    `--repo`. A standalone run (`--repo` = product root) therefore scans its own deliberately bad
    Semgrep fixtures.
- **No agent entry point.** There is no `AGENTS.md`. `README.md` and `MODULE.md` describe only the
  "submodule of notaire" view. Neither names the four repositories or how they are pinned.
- **Markdownlint**, run with notaire's `.markdownlint-cli2.jsonc` (markdownlint-cli2 0.24.2), reports 3
  MD018 errors:
  - `docs/ASSESSMENT-2026-11-05.md:169`;
  - `docs/CYBERSECURITY-PROGRAM.md:236`;
  - `docs/CYBERSECURITY-PROGRAM.md:237`.

  The cause is a wrapped line that starts with `#<issue>`. notaire-security has no lint config of its
  own.

## Scope decision

NT-5 remains limited to the notaire-security acceptance criteria. The notaire pre-push gate fails at
the supplied base; related notaire preflight work is assigned to NT-3/NT-7 in the assessment, and
missing satellite pre-push declarations are outside this intent. These baseline failures do not
expand NT-5. Do not skip, weaken, override, or redefine pre-push gates or their declarations. The
only planned skips are named skips for adopter checks whose optional prerequisite is absent, as in
scenario 4; they remain reported as skipped, never passed. Product changes remain in
notaire-security; notaire's preflight and satellite pre-push gate configuration are not write
targets. In particular, `.github/workflows/ci.yml` is unchanged. Run Markdown lint as a verification
command only.

## What changes

All product changes are in **notaire-security**. In notaire, only this record changes. infrastructure
and notaire-testing get only the minimal plan-gate profile (see Write set).

1. **One adopter resolver (the seam)**, a new root module `adopter_layout.py`. It exports `SECURITY`,
   `REPO_ROOT`, `ADOPTER_CHECKOUT`, `NOTAIRE_APP_ROOT` and `requires(*relative_paths)`.
   - Resolution order:
     1. `NOTAIRE_APP_ROOT` from the environment. It must be an existing directory; otherwise the
        module raises an error that names the variable. There is no silent fall-back to standalone.
     2. The parent directory when it holds `docker-compose.yml` or `docker-compose.prod.yml`. This is
        today's submodule detection, unchanged.
     3. Standalone: `REPO_ROOT = SECURITY`.
   - `requires(...)` returns a `unittest.skipUnless` decorator. Its reason names the missing adopter
     path and the seam, for example: `needs notaire's infra/observability/docker-compose.yml (initialise
     the infra/ submodule or set NOTAIRE_APP_ROOT)`.
   - `tests/_layout.py` becomes a re-export shim, so the 14 `from _layout import …` lines stay.
   - The copies in `run_gates.py` and `scan_secrets.py` are **deleted** in favour of the import.
2. **Adopter-dependent checks declare their dependency.** Every test that reads a notaire path declares
   it through `requires(...)` (or the existing `ADOPTER_CHECKOUT` guard). This includes the
   infra-dependent ones: `test_image_pins_and_dependabot` (`INFRA_COMPOSE`), `test_security_policy`
   (`infra/observability/prometheus/alert-rules.yml`, `grafana`) and `test_security_gate_surface`
   (`InfraReportServiceTest`). A missing sibling submodule becomes a named skip, never a
   `FileNotFoundError`. Hard-coded adopter paths go through `REPO_ROOT`; none is computed from `..`.
3. **`verify.sh` verifies the whole product**, in one pass each:
   - `bash -n` over every `*.sh` file under the product root, excluding `.tools/`;
   - one `python3 -m unittest discover -s tests -p 'test_*.py'` instead of 9 hand-listed processes;
   - then the secret scan (`scan_secrets.py`).

   It honours `NOTAIRE_APP_ROOT` through the resolver and prints the resolved mode (`standalone` or
   `adopter: <path>`) so a skip count can be read in context.
4. **Script paths become product-relative.**
   - `tools/ensure_local_tools.sh` installs into `<product root>/.tools`. That is the same directory as
     `security/.tools` when the product is a submodule, so notaire's CI and preflight do not change.
   - `run_gates.py` computes its Semgrep and Trivy exclusions as `SECURITY` relative to `--repo`. It
     leaves them out when `SECURITY` is not under `--repo` (sibling layout).
   - Usage comments and messages in `apply-protect-main-ruleset.sh`, `assert-protect-main-ruleset.sh`,
     `enable-gh-secure.sh`, `check_installation_isolation.py`, `publish_summary.py`, `run_gates.py` and
     the `Run with:` docstrings in `tests/` name the product-relative command first and the
     `security/…` adopter form second.
   - `policy/security-policy.yml` keeps its adopter-relative tool paths. Notaire's CU78 docs and
     OpenSpec specs cite them. One header comment states that they are relative to the adopter
     checkout.
5. **Faster secret scan (the hot path of `verify.sh` and the local gate).** `scan_secrets.scan_tree`
   walks with `os.walk` and prunes `SKIP_DIRS` before descending. Today it uses `rglob("*")` and then
   filters, which visits every file under `node_modules/`, `target/` and `.git/`. The findings stay the
   same; the property test in the Test plan checks this.
6. **Docs describe the split four-repo topology.**
   - `README.md` and `MODULE.md` get a "Where this fits" section that names:
     - `notaire` (product, fleet, adopter);
     - `infrastructure` (submodule `infra/`);
     - `notaire-security` (this repository, submodule `security/`, release pin `security-v1.0.x`);
     - `notaire-testing` (workflow-pinned, `NOTAIRE_TESTING_ROOT`).
   - Both state the two verify modes and the `NOTAIRE_APP_ROOT` seam.
   - `MODULE.md`'s `Verify:` line stops calling the adopter-relative path. It says "from notaire, the
     module manifest runs this same script at `security/verify.sh`".
   - `docs/*.md` (all 7 files):
     - links into notaire become absolute `https://github.com/matiaspakua/notaire/blob/main/…` URLs;
     - adopter commands are written as adopter commands (`$NOTAIRE_APP_ROOT/…` or in fenced blocks),
       not as paths of this repository;
     - the 3 MD018 lines are rewrapped.
   - `docs/SECURITY-FLEET-CONTRACT.md` documents the seam table: `NOTAIRE_APP_ROOT`, the
     compose-marker fallback, `NOTAIRE_TESTING_ROOT`, `--repo`, and `reports/security/latest/`.
   - The doc text that tests pin (`security/run_gates.py`, `OWASP Threat Dragon`, `pytm`,
     `preflight.sh --full`, `#1683`, `#2010`) is kept.
7. **`AGENTS.md` (new).**
   - **Authority:** links to notaire's `CONSTITUTION.md` and `AGENTS.md` by absolute URL. This file does
     not contradict them.
   - **Rules:** tests first, Conventional Commits, never commit to `main`, release pin, and the
     CYBERSECURITY-PROGRAM §8 rule "do not weaken Trivy, CodeQL, the secret scan or image-pin tests".
   - **Verify:** both modes.
   - **Seams:** the seam table.
   - **What must stay in notaire:** the ADR-024 table.

   It follows the shape of NT-4's `infrastructure/AGENTS.md`, so the satellites read alike.
8. **Markdown lint.**
   - `.markdownlint-cli2.jsonc` follows notaire's rules, the same configuration infrastructure gets
     in NT-4.
   - Run markdownlint as a verification command. Do not add a workflow step or change
     `.github/workflows/ci.yml`.

No file moves between repositories, and notaire's `security` gitlink is not bumped (see Open questions).

## Acceptance scenarios

1. WHEN the broken-path checker runs from notaire with `--repo notaire-security=../notaire-security`
   THEN it prints no line that starts with `notaire-security/` (zero `missing` and zero `unresolved` for
   notaire-security).
2. WHEN `verify.sh` runs in a standalone notaire-security clone with `NOTAIRE_APP_ROOT` unset THEN
   it does all of the following and exits 0:
   - syntax-checks every tracked `*.sh`;
   - runs every `tests/test_*.py` (92 tests at the base count);
   - runs `scan_secrets.py`.
3. WHEN notaire-security sits at `notaire/security/` with `infra/` initialised THEN its `verify.sh` (run from notaire as `security/verify.sh`)
   exits 0. Every adopter test runs, except those whose tool is absent: semgrep, `frontend/node_modules`,
   and `NOTAIRE_TESTING_ROOT`.
4. WHEN notaire-security sits at `notaire/security/` with `infra/` *not* initialised THEN `bash
   security/verify.sh` exits 0. Each infra-dependent test is reported skipped with a reason that names
   `infra/` and the seam, and no test errors with `FileNotFoundError`.
5. WHEN `NOTAIRE_APP_ROOT` names a notaire checkout THEN a standalone clone's resolver reports
   `ADOPTER_CHECKOUT` true and `REPO_ROOT` equal to that path. WHEN it is unset and the parent has a
   compose marker THEN the parent is used. WHEN neither applies THEN the mode is standalone.
6. WHEN `NOTAIRE_APP_ROOT` names a path that does not exist THEN the resolver fails with an error naming
   `NOTAIRE_APP_ROOT`, and `verify.sh` exits non-zero. It never silently falls back to standalone.
7. WHEN `tools/ensure_local_tools.sh` runs in a standalone clone THEN it creates `.tools/` inside that
   clone, the directory `run_gates.resolve_semgrep` and `resolve_trivy` read, and nothing outside it.
8. WHEN `run_gates.assess_sast` runs with `--repo` equal to the product root THEN Semgrep's tree scan
   excludes `semgrep/fixtures` and `.tools`. WHEN `--repo` is the adopter parent THEN it excludes
   `security/semgrep/fixtures` and `security/.tools`, as today.
9. WHEN `scan_secrets.scan_tree` scans a tree THEN it returns the same findings as the `rglob` walk it
   replaces, and it never opens a file under a `SKIP_DIRS` directory.
10. WHEN `AGENTS.md` is read THEN it:
    - links to notaire's `CONSTITUTION.md` and `AGENTS.md`;
    - names `verify.sh`, `NOTAIRE_APP_ROOT`, Conventional Commits, tests first and the no-weakening
      rule;
    - has every repository path it names in backticks existing in this repository.
11. WHEN `README.md`, `MODULE.md` and `docs/SECURITY-FLEET-CONTRACT.md` are read THEN each names the four
    repositories (`notaire`, `infrastructure`, `notaire-security`, `notaire-testing`) and how each is
    consumed (submodule `infra/`, submodule `security/`, workflow pin).
12. WHEN markdownlint-cli2 runs with the repository's `.markdownlint-cli2.jsonc` THEN `README.md`,
    `MODULE.md`, `AGENTS.md`, `SECURITY.md` and `docs/**/*.md` report 0 errors.
13. WHEN any tracked Markdown file in notaire-security has a relative link, or a `bash`/`sh`/`python3`
    call of a path, outside a fenced block THEN that path exists in notaire-security. This guards
    scenario 1 inside the satellite's own CI, which cannot run notaire's checker.
14. WHEN the NT-5 diff is reviewed THEN `.github/workflows/ci.yml`, notaire preflight scripts, and
    satellite pre-push gate declarations are unchanged; no pre-push gate is skipped or weakened.

## Test plan

Each test is written first and fails at the base, except where the row says "guard". Tests live in
notaire-security's `tests/`, run through `verify.sh`.

| Scenario | Test (level) | File |
|---|---|---|
| 1 | Checker command below (command gate): `grep -c '^notaire-security/'` is `0` | notaire's checker |
| 13 (guards 1) | `test_markdown_links_and_calls_resolve_in_this_repository` (unit, `git ls-files` index, same ignore rules as the checker) | `tests/test_docs_topology.py` (new) |
| 2 | `test_verify_syntax_checks_every_tracked_shell_script` (parses `verify.sh`, compares with `git ls-files '*.sh'`) | `tests/test_verify_contract.py` (new) |
| 2 | `test_verify_discovers_every_test_file` (no hand-listed `tests/test_*.py`; discovery covers all 14) | same |
| 2 | Command gate: `verify.sh` exits 0, in a clean clone | — |
| 3, 4 | `test_infra_dependent_checks_skip_with_named_reason_when_infra_absent` (temp adopter fixture with compose marker, no `infra/`; runs the three infra-reading test modules in a subprocess; asserts exit 0, no `FileNotFoundError`, and that skip reasons contain `infra/`) — bug B3 | `tests/test_adopter_layout.py` (new) |
| 3 | Command gate (as-submodule, see below): exit 0 | — |
| 5 | `test_env_seam_selects_the_adopter`, `test_compose_marker_selects_the_parent`, `test_standalone_when_neither` (subprocess, all 3 × {env set, unset} cases enumerated) | `tests/test_adopter_layout.py` |
| 6 | `test_missing_notaire_app_root_is_an_error_not_standalone` | same |
| 5 (I1) | `test_resolver_is_the_only_adopter_detection` (no `docker-compose.yml` probe outside `adopter_layout.py`; `run_gates`/`scan_secrets`/`_layout` import it) | same |
| 7 | `test_ensure_local_tools_installs_under_the_product_root` (copy of the product in a temp dir; stub `python3` on `PATH` whose `-m venv` fails, run with `--semgrep`; assert `<copy>/.tools/bin` exists and `<tmp>/security/.tools` does not) — bug B1 | `tests/test_local_tools_paths.py` (new) |
| 8 | `test_sast_excludes_are_relative_to_the_scanned_repo` (stub semgrep binary that records argv; both layouts) — bug B2 | `tests/test_security_cases.py` |
| 9 | `test_pruned_walk_matches_rglob_and_skips_skip_dirs` (property: generated trees with files in and under `SKIP_DIRS`, seeded; old walk ≡ new walk; a file under `node_modules/` with a fake key is never reported) | `tests/test_security_policy.py` |
| 10 | `test_agents_md_states_authority_rules_verify_and_seams`, `test_agents_md_paths_exist` | `tests/test_docs_topology.py` |
| 11 | `test_readme_module_and_contract_name_the_four_repositories` | same |
| 12 | markdownlint-cli2 with `.markdownlint-cli2.jsonc` (command gate) | — |
| B4 regression | `test_verify_discovers_every_test_file` above fails at the base (5 files missing) | `tests/test_verify_contract.py` |
| 14 | Review diff against each repository base; confirm no CI workflow, notaire preflight, or satellite pre-push gate declaration changes, and no pre-push gate is skipped/weakened | command / review |

Gate commands the build keeps green (fenced: they name notaire paths):

```bash
# notaire-security, standalone
bash verify.sh
npx --no-install markdownlint-cli2 --config .markdownlint-cli2.jsonc "*.md" "docs/**/*.md"
# notaire: checker (scenario 1) — expect no notaire-security/ line
cd ../notaire && python3 workspace/sdlc/check-broken-paths.py --repo notaire-security=../notaire-security | grep '^notaire-security/'
# as-submodule (scenarios 3, 4): use a disposable notaire-shaped fixture with security/ copied from
# this checkout; run bash security/verify.sh with and without infra/ in that fixture. Do not use the
# live security/ gitlink or modify the sibling worktrees.
# seam (scenario 5): from notaire-security
NOTAIRE_APP_ROOT=../notaire bash verify.sh
aisdlc gate plan   # in each of the four repositories
```

## Write set

notaire-security:

- `adopter_layout.py` (new), `tests/_layout.py` (shim), `run_gates.py`, `scan_secrets.py`, `verify.sh`
- `tools/ensure_local_tools.sh`, `apply-protect-main-ruleset.sh`, `assert-protect-main-ruleset.sh`,
  `enable-gh-secure.sh`, `check_installation_isolation.py`, `publish_summary.py` (usage text only)
- `policy/security-policy.yml` (one header comment)
- `tests/test_*.py`: `requires(...)` declarations, `Run with:` docstrings, scenario 8 and 9 tests
- `tests/test_adopter_layout.py`, `tests/test_verify_contract.py`, `tests/test_docs_topology.py`,
  `tests/test_local_tools_paths.py` (new)
- `AGENTS.md` (new), `README.md`, `MODULE.md`, `docs/*.md` (7 files)
- `.markdownlint-cli2.jsonc` (new); `.github/workflows/ci.yml` is explicitly unchanged
- `.aisdlc/aisdlc.toml`, `.aisdlc/.gitignore`, `.aisdlc/changes/notaire-security-standalone.md` (plan stage)

notaire: `.aisdlc/changes/notaire-security-standalone.md` (this record) only.

infrastructure and notaire-testing: `.aisdlc/aisdlc.toml`, `.aisdlc/.gitignore` and
`.aisdlc/changes/notaire-security-standalone.md` only (plan stage). The factory runs `aisdlc gate plan` in
every repository of the line, and its setup could not scaffold a profile (`.factory/setup/*.aisdlc.json`:
`aisdlc init` without `--name`). The profiles are byte-identical to the ones NT-4 adds, so the two
branches do not conflict.

## Engineering rules at stake (for the build and the review)

- **Slow path (rule 1).**
  - **`verify.sh`.** It starts 9 interpreters for 76 tests: 0.68–0.79 s over 3 runs at the base. One
    `unittest discover` process runs all 92 tests in 0.27–0.28 s, so it runs more tests in about a
    third of the time.
  - **`scan_secrets.scan_tree`, the bigger factor.** `rglob("*")` visits every entry and filters
    afterwards. On this notaire checkout (no `node_modules`) that is 13,723 entries in 0.14 s, against
    0.07 s for a pruned `os.walk` over 10,069 files. A developer checkout with
    `frontend/node_modules` multiplies the visited set. Target: ≥10× on a fixture with a
    50,000-file `node_modules/`.
  - Measure with a timed `scan_secrets.py` run against that fixture (via `NOTAIRE_APP_ROOT`), and
    with three timed `verify.sh` runs (`/usr/bin/time -p`), before and after.
- **Code that can go (rule 2).**
  - Two of the three copies of adopter detection (`run_gates.py`, `scan_secrets.py`).
  - `tests/_layout.py` body, which becomes a shim.
  - The 9 hand-listed test lines and the 2 hand-listed `bash -n` lines in `verify.sh`.
  - The `REPO_ROOT = REPO_ROOT` self-assignments in 4 test files.

  New code is the resolver, the docs and `AGENTS.md`. The docs guard (scenario 13) is a small
  re-statement of the checker's link/call rule. It is kept because the satellite's CI cannot run
  notaire's checker; ADR-S3 (NT-7) may retire it. Report lines added and removed.
- **Bugs to pin (rule 3).** Each gets a test named after it that fails at the base.
  - **B1** `ensure_local_tools.sh` installs outside a standalone clone (scenario 7).
  - **B2** Semgrep and Trivy exclusions are adopter-relative, so standalone scans its own bad fixtures
    (scenario 8).
  - **B3** Infra-dependent tests raise `FileNotFoundError` when `infra/` is not initialised (scenario
    4).
  - **B4** `verify.sh` skips 5 test files and 3 shell scripts (scenario 2).
  - **B5** 32 checker findings (scenarios 1 and 13).
  - **B6** `NOTAIRE_APP_ROOT` is ignored (scenario 5).
- **Invariants (rule 4).**
  - **I1** There is exactly one adopter resolver: no other module probes for `docker-compose.yml`
    (scenario 5 row).
  - **I2** A missing adopter path is a named skip or an error. It is never a pass and never an
    uncaught `FileNotFoundError` (scenarios 4 and 6).
  - **I3** Every tracked `*.sh` is syntax-checked and every `tests/test_*.py` runs. Both are checked
    against `git ls-files`, a finite set, every case (scenario 2).
  - **I4** The pruned walk finds exactly what the full walk finds outside `SKIP_DIRS`. A property test
    checks this over generated trees (scenario 9).
  - **I5** The tools directory written by `ensure_local_tools.sh` equals the one `run_gates.py` reads,
    in both layouts (scenario 7).
  - **I6** The as-submodule skip count is no greater than the standalone count (NT-2 I6), re-measured
    and reported.

## Traceability

| Item | Reference |
|---|---|
| Intent | NT-5 (factory), vault key `4af95565-NT-5` |
| Prior work | NT-2 assessment (`notaire/docs/300-development/REPO-SPLIT-ASSESSMENT.md`, finding `workspace/modules.yaml:64` → NT-5, ADR-S4 seams), ADR-024 (topology), ADR-026 (module manifest), #2514 (security extract) |
| Sibling | NT-4 (`infrastructure`): same seam name `NOTAIRE_APP_ROOT`, same `AGENTS.md` shape, same lint config |
| Base commits | notaire `f867dde6dccb` (includes NT-2's checker), infrastructure `a00954720ef8`, notaire-security `654c7512cfb0`, notaire-testing `9ee236dbc851` |
| Scenarios → tests | Test plan table above |
| Commits / PR / release | Filled by the factory at deliver |

## Open questions

- [not blocking] NT-5 has no GitHub issue. The satellite profile accepts `#NT-5`. notaire's plan gate
  validates OpenSpec changes, not this record. Should an Owner open an issue so commits can carry `#n`?
- [not blocking] Should notaire's `security` gitlink be bumped to the NT-5 commit, and the release pin
  moved to `security-v1.0.2`? Default: no. NT-5 changes notaire-security only. Bumping the pin is a
  release step for the Owner (or NT-7, cross-repo-refs). Note that notaire's `AGENTS.md` already says
  `security-v1.0.1` while the gitlink is `654c7512cfb0` and the README says `security-v1.0.0`. The
  build records which tag that SHA carries and does not change notaire.
- [not blocking] notaire still holds copies of the program docs under `docs/200-architecture/206-security/`
  (`CYBERSECURITY-PROGRAM.md`, `ASSESSMENT-2026-11-05.md`, `SECURITY-TOOLS.md`, `MONITORING.md`,
  `HTTPS-TLS-RUNBOOK.md`, `INSTALLATION-ISOLATION-CHECKLIST.md`). `MODULE.md` says the program docs live
  here. Which copy is canonical is a notaire (NT-3) or cross-repo-refs (NT-7) decision. NT-5 links to the
  notaire tree only for code-tied threat models and agent procedure.
- [not blocking] Is a skip acceptable when notaire's `infra/` is not initialised (scenario 4), or must the
  as-submodule run fail? Default: a named skip, consistent with "skipped is never passed". The skip is
  printed and counted, and notaire's own `workspace/verify.sh` already fails on uninitialised submodules
  (NT-2 B3, owned by NT-7).
- [not blocking] Should infra-dependent checks get their own seam (for example `NOTAIRE_INFRA_ROOT`) instead of
  `$NOTAIRE_APP_ROOT/infra`? Default: no. Nothing asks for it, and NT-4 defines no such variable.
- [not blocking] `policy/security-policy.yml` names tools by adopter path (`security/scan_secrets.py`).
  notaire's CU78 and OpenSpec specs cite those paths, so they stay. Should a later change make them
  product-relative across both repositories?

Wiki pages used: none (the listed pages cover infrastructure configuration, not notaire-security).
