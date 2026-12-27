# The security check of a release passes when the version is sound and fails when it is not

Issue: NOTA-19 (tracker issue matiaspakua/notaire#2631). Use case: CU78. Requirement: SR-13.
Sibling record: `docs/openspec/changes/release-security-check.md` in `matiaspakua/notaire` (workflow, guard, pages, delivery).
This repository is merged first.

## Why

The release job of Notaire runs the gate of this repository without ever installing Trivy, so SEC-IAC-01 and
SEC-SBOM-01 always fail there. Installing it is not enough, because the gate can also pass when it should not:

- SEC-IAC-01 passes whatever it finds. On Notaire `7a9088adb` it says `PASS … HIGH=12 CRITICAL=0`.
- SEC-IAC-01 and SEC-SBOM-01 pass when Trivy wrote no report. An SBOM with no component passes too.
- Both write to a fixed file, so the report of an earlier run can be read as today's.
- With a damaged checks bundle in the cache, Trivy 0.75.0 reports no problem at all and ends with 0.
- The preparation runs an install script from Trivy's moving `main` branch, pins no checksum, starts a binary to learn
  its version, prefers any `trivy` on the PATH for the data, tries once, and hides the cause (`curl -s`).

## What changes

**Preparation, `tools/ensure_local_tools.sh`**

- The versions stay here, in one place (`SEMGREP_VERSION`, `TRIVY_VERSION`: Notaire's tests read the second), joined
  by the SHA-256 values below. No environment variable or option replaces a pin.
- Trivy comes from its release archive. The archive's checksum is compared before it is unpacked, the binary's before
  it replaces the old one. An installed binary is accepted by its checksum, without starting it and without network.
- Semgrep's wheel is fetched alone (`pip download --no-deps`), compared, then installed. An installed one is
  recognised by the version in its package metadata, without starting it.
- `--db` uses only that Trivy, never one from the PATH, and installs it when it is absent.
- Each download gets at most 3 attempts, with waits of 5 and 15 seconds. An attempt is limited to 2 minutes for a
  scanner and 5 for the data, so an item that fails three times still ends inside the job's 30 minutes. Each attempt prints item, number
  and result; the last failure prints the tool's own cause. User names, passwords, tokens and URL queries are removed first.
- A wrong checksum is not tried again: it stops at once, names the item, and deletes the file.
- The options `--db` and `--semgrep` stay: this repository's own `ci.yml` uses the second.
- New `--check`: no network, no download. It says whether the pinned scanners are in place and names each one that is not.

**Gate, `run_gates.py` and `cases/catalog.yml`**

- The scanners are the prepared ones only, as `--check` says. The search on the PATH goes.
- SEC-IAC-01 becomes blocking, in the catalog and in the code, and fails on any HIGH or CRITICAL finding, with the
  file and rule of the first ones in its detail.
- SEC-IAC-01 uses the checks inside the pinned binary: an empty temporary cache and `--skip-check-update`. The gate
  then downloads nothing. It fails when Trivy inspected no configuration file.
- SEC-SBOM-01 fails when Trivy ends with an error, or the list is missing, unreadable or without components.
- Both delete the old report before the scan.
- Missing scanner or data: every check that needs it fails and names the item and the preparation command.
- `report.json` and `index.html` gain the scanner versions and the dates of the vulnerability and Java data.

**Summary, `publish_summary.py`:** shows the scanner versions and data dates above the table of checks.

**Pages:** `docs/SECURITY-TOOLS.md` (preparation, checksums, how to change a version), the SR-13 row of
`docs/THREAT-MODEL.md`, and row A05 of `docs/OWASP-TOP10.md`, which calls SEC-IAC-01 a report.

**What a developer notices,** once Notaire's pointer moves: the local profile runs the same code. A HIGH configuration problem now stops the pre-push
gate too, and a scanner found only on the PATH is no longer enough: the message names the preparation command.

Unchanged: the other checks, their severities, `verify.sh`, and SEC-SCA-01, which in a release is still Notaire's own
Trivy step (out of scope).

### The pinned values

The archive values are those of the release's `trivy_0.75.0_checksums.txt`. The binary values were computed on 2026-12-27
from the four archives; the three downloaded for Linux and Intel macOS and the one for Apple silicon each matched its line.

| Trivy 0.75.0 | Archive | Binary |
|---|---|---|
| Linux-64bit | `c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f` | `93f9da8e4ba5e0c1c76d8234ed2494cf9afb0a96fd21953e424bb795f3299b8e` |
| Linux-ARM64 | `a1ee9f6ffb7d112b64ff726a2a0717c21175c1114361391f4a132956751a13b3` | `869e310e208f0f2e3e90e4f842cc6adaa2b2c046fecbaade481e6b23fcc8f2a9` |
| macOS-64bit | `291edaa9778acbe4693d067b5ad60ee11570e5ac68296e85595417528ca641e4` | `484287e06ab2e4038c42ba396da8637aaaca0967e3e65840563706a0284169b4` |
| macOS-ARM64 | `4a77108cccf8e55c8d6823e1e759939a622277e66cd0daa3c1fc621ed69e4568` | `32b84c068e11e5381fc85d3fe2e8ac238659ab22524ce1b2b9dfcbd0b1f7331a` |

| Semgrep 1.180.0 wheel (PyPI) | SHA-256 |
|---|---|
| Linux x86_64 (manylinux) | `16db2e2706ab814a975eeec25debfad49abba846b7c513d88e041447152f8447` |
| Linux aarch64 (manylinux) | `cba06f64b10e5ec86a0b3a9757cfdfdf3ce6c2bbdb5e98762aa2a4b0a296f8ca` |
| macOS x86_64 | `f074dcfd6a56095fde32c354af27ef0cce6d15607bef42fa50964dd7042b667d` |
| macOS arm64 | `9c61070eaa7de785a8318e1d00de6c9151efa660cc3e58c3e2ffd6f5e6180af7` |

Any other platform stops with a message that names it.

### Build order

1. **Red.** The tests of the plan below, all in files `verify.sh` already lists, so that file does not change. The
   preparation tests copy the script into a temporary folder, replace the pinned values in the copy, and put stand-in
   `curl`, `pip` and `trivy` first on the PATH: no network, no real scanner. The waits are skipped by a stand-in `sleep`.
2. **Green.** Preparation, gate, summary, pages. The script must run on bash 3.2 (macOS) and on Linux.
3. `test_downloads_trivy_db_into_tools_cache` today relies on a `trivy` from the PATH. It moves to the copied script and
   also asserts that the PATH one is never started. That is stricter, not weaker.
4. **New tests go in classes without the "adopter" skip,** because most existing classes, and all of
   `test_security_gate_surface.py`, are skipped when this repository stands alone. A new test that needs a real scanner
   is the only one that may say "not run"; Notaire's process jobs prepare the scanners and run it.
5. **Against Notaire's tree.** In a temporary folder, unpack Notaire's `git archive HEAD`, add its `infra` and `security`
   folders, lay this repository's files over `security`, and run the three test files there: no test is skipped for a
   missing product tree (29 of 29 ran on the base, in about 20 seconds). Then run the new gate there with
   `--profile ci --no-install --only SEC-IAC-01`. It must **fail** with `HIGH=12` until the infrastructure is corrected: that
   failure is the proof on real data, not a defect of the build. Without a prepared scanner, record "not run".
   Delete the folder afterwards, and never write into `notaire/security/`.
6. `test_planted_semgrep_finding_fails_sast_offline` fails by design without a prepared Semgrep, and today a Semgrep
   from the PATH can serve it. Afterwards only a prepared one does: this folder's, or the one in `../notaire/security`,
   which the test already looks for.

### Engineering rules

- **Hot path (rule 1):** none. Checking the Trivy binary's checksum took 0.09 s here.
- **Less code (rule 2):** the search on the PATH, the pipe to `install.sh` (written twice) and the two branches that
  pass without a report go.
- **Bugs to pin (rule 3):** a HIGH problem passes; no report passes; an empty SBOM passes; an old report is read; a
  damaged bundle hides problems; an unpinned Trivy runs; the download hides its cause.
- **Invariants (rule 4):** no `docs/INVARIANTS.md` here, so none is reserved. The tests check every case:
  1. a Trivy check passes only on exit 0 and a complete report written by this run (every pair of exit code and report state);
  2. no downloaded scanner starts before its checksum matched;
  3. every check of the catalog is in the report once, with the catalog's `blocking`.

## Acceptance scenarios

The numbers are those of the intent. Scenarios 1 to 3 are proved in Notaire.

1. WHEN `ci.yml` is started by hand on the branch, up to date with main THEN SEC-IAC-01 and SEC-SBOM-01 run Trivy and pass, the Security Scan job ends passed AND no image is published.
2. WHEN the security gate starts, on a version tag or a manual run THEN Trivy and its data were already prepared in that same run.
3. WHEN a workflow job runs the gate without preparing the scanners first THEN the guard test fails and names the job, as it does on main `9348dcd1c`.
4. WHEN a HIGH configuration problem is planted, in the release profile THEN SEC-IAC-01 fails AND the gate ends with an error.
5. WHEN Trivy or its vulnerability data is missing, in the release profile THEN each check that needs it fails and names what is missing and the preparation command AND none passes or is skipped.
6. WHEN Trivy ends with an error or writes no component list THEN SEC-SBOM-01 fails.
7. WHEN there is a dependency with a fixed HIGH vulnerability, a planted secret or a planted code finding THEN the release security job still fails.
8. WHEN the first download fails and the second works THEN the preparation goes on AND its output shows both attempts.
9. WHEN every attempt fails THEN the preparation fails, names the item and shows the cause given by the download AND no secret is in the output.
10. WHEN a downloaded scanner has another checksum or version than the pinned one THEN it is never run AND the preparation fails.
11. WHEN a run is finished THEN the summary lists every check with its verdict, the scanner version and the date of the data.
12. WHEN the change is compared with main THEN no check, severity or trigger is removed or loosened AND no suppression, exception or `continue-on-error` is added.

## Test plan

Each file runs alone, as `python3 tests/<file>`. New tests unless marked "exists". Each new one fails first on `8182705`, except those of scenario 12, which hold before and after.

| Scenario | Test that proves it |
|---|---|
| Scenario 1 | In Notaire: the guard, then the Owner's manual run |
| Scenario 2 | In Notaire: the guard. Here `test_iac_scan_downloads_nothing` (`tests/test_security_cases.py`): the command has `--skip-check-update` and an empty cache |
| Scenario 3 | In Notaire: the guard |
| Scenario 4 | `tests/test_security_cases.py`: `test_high_misconfiguration_fails_the_release_gate` (stand-in Trivy, exit code of the whole gate in profile `ci`); `test_planted_high_misconfiguration_fails_iac` and `test_damaged_checks_bundle_hides_nothing` (real Trivy; without it they say not run, never passed) |
| Scenario 5 | `tests/test_security_cases.py`: `test_release_gate_fails_every_check_without_its_scanner_or_data`, for no Trivy, no vulnerability data, no Java data, no Semgrep, and an unpinned `trivy` on the PATH |
| Scenario 6 | `tests/test_security_cases.py`: `test_trivy_check_passes_only_on_a_report_of_this_run`: both checks, exit 0 and 1, with the report missing, old, empty, not JSON, without content, and complete |
| Scenario 7 | `tests/test_security_cases.py`, exist: `test_planted_secret_fails`, `test_planted_semgrep_finding_fails_sast_offline`, `test_tomcat_11_0_26_fails_sca_with_prepared_db`. The release's dependency step is checked in Notaire |
| Scenario 8 | `tests/test_ensure_local_tools.py`: `test_second_attempt_works_and_both_are_shown`, for each of the four items |
| Scenario 9 | `tests/test_ensure_local_tools.py`: `test_every_attempt_fails_names_item_and_cause_without_secret`: 3 attempts and no more; the stand-in's error holds a password in a URL, a token and a signed query |
| Scenario 10 | `tests/test_ensure_local_tools.py`: `test_wrong_checksum_is_never_run`, `test_other_version_is_never_run`, `test_trivy_on_the_path_is_never_run`. The stand-in scanner leaves a mark when it starts; there must be none |
| Scenario 11 | `tests/test_security_gate_surface.py`: `test_summary_shows_every_check_scanner_version_and_data_date`, from a report the gate's own writer made, in a new class that also runs when this repository stands alone |
| Scenario 12 | `tests/test_security_cases.py`: `test_no_check_is_removed_or_less_blocking`: the ten ids of today's catalog, with their `blocking`, and the severities `HIGH,CRITICAL` |

## Traceability

- Issue #2631 → CU78 → SR-13 → scenarios 1 to 12 → the tests above → commits and pull request made by the factory →
  merge commit here → a person moves Notaire's pointer → the Owner's run of `ci.yml`.
- The SR-13 row of `docs/THREAT-MODEL.md` names the checks and tests that support it.
- Rollback: revert the merge in Notaire. The release check then fails again, which is the safe side.

## Decision

Chosen: one preparation command, already used by the process jobs, that installs the pinned scanners after comparing
their checksums, and a gate that accepts only those and passes only on a complete report of the same run. Not chosen:
the setup action of Trivy in `ci.yml`, because versions would live in two places and a developer's gate would differ
from the release's; `trivy` from the PATH when its version text matches, because that starts an unknown program to ask
who it is; preparing the checks bundle as a third download, because it moves without a version and a damaged copy
passes silently, while the checks inside the pinned binary gave the same 12 findings; a level below HIGH/CRITICAL or an
exception for today's findings, because the intent forbids it. No ADR: no service, store or interface moves.

## Threats

- A changed or replaced download runs with the job's rights. The checksum is compared before the file is unpacked or started, and a mismatch stops the job.
- A `trivy` placed on the PATH answers "no problem". The gate and the preparation never look there.
- An old or empty report is taken for a pass. The old one is deleted first; a missing, empty or unreadable one fails.
- The checks inside the binary age with the pinned version. A newer rule arrives only when a person moves the version, which `docs/SECURITY-TOOLS.md` explains.
- A download error prints a password or a signed address in a public log. The cause is cleaned before it is printed, and a test plants all three kinds.
- Somebody edits the pin and the checksum together. That is a visible change here, reviewed by a person; nothing at run time can replace them.
- Retries hide a real failure. They are limited to three, all shown, and the last failure fails the job.

## Write set

- `tools/ensure_local_tools.sh`
- `run_gates.py`
- `cases/catalog.yml`
- `publish_summary.py`
- `tests/test_ensure_local_tools.py`
- `tests/test_security_cases.py`
- `tests/test_security_gate_surface.py`
- `docs/SECURITY-TOOLS.md`
- `docs/THREAT-MODEL.md`
- `docs/OWASP-TOP10.md`
- `.aisdlc/changes/release-security-check.md`

## Open questions

- [not blocking] Notaire's pointer moves to this version only after the 12 HIGH problems of the infrastructure repository are corrected. The sibling record holds them and the order of delivery.
- [not blocking] The packages Semgrep depends on are installed by `pip` without a checksum of ours, as today. Pinning them needs a lock file for each platform; default: not in this intent.
- [not blocking] The gate asks that the vulnerability data exists and shows its date; it sets no maximum age. A release always downloads it in the same run. Scheduled refresh is out of scope.
