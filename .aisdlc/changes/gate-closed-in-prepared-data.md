# Security cases give the same verdict closed in (NOTA-1)

Issue: #2611 (factory intent NOTA-1)

## Why

Intent NOTA-1 makes Notaire's pull-request gate pass on a clean `main` and give the same verdict
closed in (macOS, no network, writes only in the checkout and the given `TMPDIR`) as with network.
The full plan is the notaire change record
`notaire/docs/openspec/changes/gate-passes-closed-in-boot-4-2-1.md`. This record covers only what
NOTA-1 changes in notaire-security, a git submodule of notaire at `security/`, delivered before
notaire (multi-team contract order).

Measured closed in at base `f586a6dacb92`:
- `tests/test_security_cases.py` `RealSemgrepTest` fails: Semgrep writes `~/.semgrep` (settings,
  log, version cache), checks its version over the network and cannot find CA certificates.
  `run_gates.py:37` sets only `SEMGREP_SEND_METRICS=off`.
- `assess_sca` (`run_gates.py:200`) and `assess_iac` run `trivy fs` with no cache folder and no
  offline flags, so each run downloads the vulnerability DB into `~/Library/Caches` over the
  network: closed in the case cannot run, with network it reads a fresher DB than the last one
  prepared, so the two verdicts can differ.
- `tools/ensure_local_tools.sh` installs Semgrep and Trivy but not the Trivy DB or Java DB.

## What changes

- `run_gates.py`: Semgrep runs with `SSL_CERT_FILE` from the vendored venv's `certifi`,
  `SEMGREP_SETTINGS_FILE`, `SEMGREP_LOG_FILE` and `SEMGREP_VERSION_CACHE_PATH` under `TMPDIR` (or the
  system temp folder when unset), and `SEMGREP_ENABLE_VERSION_CHECK=0`. The fixture finding must
  still be found, as today.
- `run_gates.py`: every Trivy call (SCA and IaC) uses `--cache-dir security/.tools/trivy-cache` and
  `--skip-db-update --skip-java-db-update --offline-scan`, with network and closed in alike, so the
  verdict depends only on prepared data. Each case's detail names the DB's `UpdatedAt` date (from
  `trivy-cache/db/metadata.json`). A missing scanner, DB or Java DB fails the case with a detail
  that names the missing item and `security/tools/ensure_local_tools.sh` — never a pass, never a skip.
- `tools/ensure_local_tools.sh` (with network) also downloads the Trivy DB and Java DB into
  `security/.tools/trivy-cache` (`trivy image --download-db-only` / `--download-java-db-only`),
  with a `--db` option to refresh them only. It writes only under `security/.tools` and `TMPDIR`.
- `.gitignore` keeps `.tools/` (cache included) out of git.
- No rule, suppression, allowlist, severity or skip-dir of a product path is added or loosened.

## Acceptance scenarios

1. WHEN SEC-SAST-01 runs closed in with `TMPDIR` set THEN Semgrep writes its settings, log and version cache only under `TMPDIR`, makes no version check, AND the planted fixture finding is still found.
2. WHEN SEC-SCA-01 runs on notaire's tree with the prepared DB THEN it passes, AND its detail gives the DB's `UpdatedAt` date.
3. WHEN a code finding, a secret or a `pom.xml` with Tomcat 11.0.26 is planted in a temporary tree THEN SAST, secrets and SCA fail, with the same verdict with network and with every connection refused.
4. WHEN Semgrep or Trivy is not installed, or the Trivy DB or Java DB is missing THEN the case fails AND its detail names the missing item and `security/tools/ensure_local_tools.sh`.
5. WHEN `tools/ensure_local_tools.sh` runs with network THEN it installs the pinned scanners and the Trivy DB and Java DB into `.tools/`, AND a second run reuses them.
6. WHEN two security runs go at once, each with its own `TMPDIR` THEN they share no temp file and each gives the verdict it gives alone.

## Test plan

Tests are written first and fail at base `f586a6dacb92`; bug tests are named after the bug.
Planted inputs are built by the test in a fresh `TMPDIR` tree — no vulnerable `pom.xml` or secret
is committed, so the real scans need no new skip.

| Scenario | Test that proves it |
|---|---|
| Scenario 1 | `tests/test_semgrep_closed_in.py::test_real_semgrep_fails_closed_in` (env points settings/log/cache into `TMPDIR`, version check off, `SSL_CERT_FILE` set); existing `tests/test_security_cases.py::RealSemgrepTest` |
| Scenario 2 | `tests/test_security_cases.py::RealTrivyTest::test_sca_passes_on_the_repo_with_prepared_db` (skipped only when the DB is absent, and then reported as not run, never passed); `::test_sca_detail_gives_db_date` (fake `metadata.json`) |
| Scenario 3 | `tests/test_security_cases.py::test_planted_semgrep_finding_fails_sast_offline`, `::test_planted_secret_fails`, `::test_tomcat_11_0_26_fails_sca_with_prepared_db`; each runs once plain and once with `HTTPS_PROXY`/`HTTP_PROXY=http://127.0.0.1:9` and compares verdicts |
| Scenario 4 | `tests/test_security_cases.py::test_missing_trivy_db_names_it_and_prep_command`, `::test_missing_scanner_names_prep_command`; `::test_sca_downloads_db_each_run` (every Trivy argv carries the cache dir and the three offline flags) |
| Scenario 5 | `tests/test_ensure_local_tools.py::test_downloads_trivy_db_into_tools_cache` (fake `trivy`/`curl` on `PATH`, asserts the calls and the target folder; no real download) |
| Scenario 6 | `tests/test_semgrep_closed_in.py::test_two_runs_with_own_tmpdir_do_not_share_files` |

Invariants (rule 4):
- A missing tool or data is never a pass: `assess_sast`/`assess_sca`/`assess_iac` are checked over
  every combination of {tool present, absent} × {DB present, absent} (finite, all cases).
- Same inputs ⇒ same verdict with and without network: Scenario 3's paired runs.

## Traceability

#2611 / NOTA-1 → scenarios 1–6 above (serve notaire scenarios 1, 6, 9, 10 and 12) → tests in the
table → commit on branch `factory/NOTA-1` of notaire-security → its pull request, merged first
and with a merge commit (never squashed or rebased) → in this line the changed files are copied into
`notaire/security/` (not recorded by git) → a person's follow-up commit on notaire's branch sets
notaire's `security` pointer and the pins in its `AGENTS.md` and `MULTI-TEAM-CONTRACT.md` to that
commit's SHA (tag `security-v1.0.5` named, created by the Owner after merge) → `CHANGELOG.md` entry.

## Decision

Chosen: every Semgrep run writes its settings, log and version cache under `TMPDIR` (or the system temp folder when unset), uses the vendored certifi certificates, and turns the version check off; every Trivy call reads only the prepared cache in `security/.tools/trivy-cache` with `--skip-db-update --skip-java-db-update --offline-scan`, with network and closed in alike; a missing scanner or DB fails the case and names `security/tools/ensure_local_tools.sh`. Not chosen: detecting a closed-in run and switching to a second offline path, because two paths can give two verdicts; downloading the Trivy DB on every SCA run, because that needs the network and can read a fresher DB than the last prepared one; skipping a case when a tool or the DB is missing, because a skip is not a pass. The preparation command fetches the scanners and both DBs once, with network, before a closed-in run.

## Threats

- A closed-in run could pass on stale vulnerability data and let a new CVE through. The SCA detail prints the DB's `UpdatedAt`; CI with network still refreshes the DB; a missing DB fails the case. Scheduled refresh is its own intent.
- Semgrep could write settings or a version cache outside the checkout and `TMPDIR`, or call home for a version check. Settings, log and cache go under `TMPDIR`, the version check is off, and the planted fixture finding must still be found.
- A missing scanner or DB could be treated as a skip and counted as a pass. The case fails and names the missing item and `security/tools/ensure_local_tools.sh`.
- Offline Trivy flags could hide a finding that a live download would have seen. Every run, with or without network, uses the same prepared cache and the same flags, so the two verdicts stay the same; the planted Tomcat 11.0.26 case still fails.
- Two runs at once could share Semgrep temp files. Each run uses its own `TMPDIR`.

## Write set

- `run_gates.py`
- `tools/ensure_local_tools.sh`
- `tests/**`
- `verify.sh`
- `.gitignore`
- `CHANGELOG.md`
- `README.md`
- `.aisdlc/changes/gate-closed-in-prepared-data.md`

## Open questions

- [not blocking] Prepared vulnerability data ages between runs; refreshing it on a schedule is its own intent. Default: CI and developers refresh with `bash security/tools/ensure_local_tools.sh --db`; the report shows the date.
- [not blocking] If Trivy 0.75.0 names the offline flags differently, the build uses that version's flags with the same meaning and records it; it does not change the Trivy version.
