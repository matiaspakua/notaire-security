#!/usr/bin/env python3
"""Preparation of scanners and the Trivy DB (#2611, NOTA-1, #2631)."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from _layout import SECURITY

ENSURE = SECURITY / "tools" / "ensure_local_tools.sh"
TRIVY_VERSION = "0.75.0"
SEMGREP_VERSION = "1.180.0"
# Planned pins from the change record. Absent on the base script; replaced when present.
PLANNED_CHECKSUMS = (
    "c6e65abddb348e25f10549df887045629cf28cc72453cd1c63acb717316b3f3f",
    "93f9da8e4ba5e0c1c76d8234ed2494cf9afb0a96fd21953e424bb795f3299b8e",
    "a1ee9f6ffb7d112b64ff726a2a0717c21175c1114361391f4a132956751a13b3",
    "869e310e208f0f2e3e90e4f842cc6adaa2b2c046fecbaade481e6b23fcc8f2a9",
    "291edaa9778acbe4693d067b5ad60ee11570e5ac68296e85595417528ca641e4",
    "484287e06ab2e4038c42ba396da8637aaaca0967e3e65840563706a0284169b4",
    "4a77108cccf8e55c8d6823e1e759939a622277e66cd0daa3c1fc621ed69e4568",
    "32b84c068e11e5381fc85d3fe2e8ac238659ab22524ce1b2b9dfcbd0b1f7331a",
    "16db2e2706ab814a975eeec25debfad49abba846b7c513d88e041447152f8447",
    "cba06f64b10e5ec86a0b3a9757cfdfdf3ce6c2bbdb5e98762aa2a4b0a296f8ca",
    "f074dcfd6a56095fde32c354af27ef0cce6d15607bef42fa50964dd7042b667d",
    "9c61070eaa7de785a8318e1d00de6c9151efa660cc3e58c3e2ffd6f5e6180af7",
)


def write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _trivy_archive(binary: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("trivy")
        info.size = len(binary)
        info.mode = 0o755
        archive.addfile(info, io.BytesIO(binary))
    return buffer.getvalue()


class EnsureLocalToolsTest(unittest.TestCase):
    def test_downloads_trivy_db_into_tools_cache(self):
        harness = _Harness(self)
        path_trivy_log = harness.work / "path-trivy.log"
        write_executable(
            harness.bindir / "trivy",
            "#!/bin/sh\n"
            f"printf '%s\\n' started >> {str(path_trivy_log)!r}\n"
            "exit 0\n",
        )
        result = harness.run("--db")
        self.assertFalse(path_trivy_log.is_file(), "PATH trivy was started")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        calls = harness.calls()
        self.assertIn("--download-db-only", calls, calls)
        self.assertIn("--download-java-db-only", calls, calls)
        self.assertIn(".tools/trivy-cache", calls.replace("\\", "/"), calls)
        source = ENSURE.read_text(encoding="utf-8")
        self.assertIn("--db", source)
        self.assertIn("trivy-cache", source)
        self.assertIn('TRIVY_VERSION="0.75.0"', source)

    def test_semgrep_version_check_sets_certs_and_tmpdir_log(self):
        source = ENSURE.read_text(encoding="utf-8")
        self.assertIn("SSL_CERT_FILE", source)
        self.assertIn("SEMGREP_LOG_FILE", source)
        self.assertIn("${TMPDIR:-/tmp}", source)
        semgrep = SECURITY / ".tools" / "venv" / "bin" / "semgrep"
        if not semgrep.is_file():
            self.skipTest("semgrep venv is absent; not run, never passed")
        work = Path(tempfile.mkdtemp(prefix="ensure-semgrep-version-"))
        self.addCleanup(lambda: shutil.rmtree(work, True))
        env = dict(os.environ)
        env["TMPDIR"] = str(work)
        env.pop("SSL_CERT_FILE", None)
        env.pop("SEMGREP_LOG_FILE", None)
        result = subprocess.run(
            ["bash", str(ENSURE), "--semgrep"],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
            cwd=SECURITY,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertNotIn(
            "Requirement already satisfied",
            result.stdout + result.stderr,
            "semgrep --version failed closed in, so ensure_local_tools reinstalled it",
        )


class ReleasePreparationTest(unittest.TestCase):
    def test_second_attempt_works_and_both_are_shown(self):
        for item in ("trivy", "semgrep", "db", "java-db"):
            with self.subTest(item=item):
                harness = _Harness(self, fail_first=item)
                flag = {"trivy": "--trivy", "semgrep": "--semgrep", "db": "--db", "java-db": "--db"}[item]
                result = harness.run(flag)
                output = result.stdout + result.stderr
                self.assertEqual(0, result.returncode, output)
                self.assertIn(f"{item} attempt 1 failed", output)
                self.assertIn(f"{item} attempt 2 succeeded", output)

    def test_every_attempt_fails_names_item_and_cause_without_secret(self):
        harness = _Harness(
            self,
            fail_always=True,
            cause=(
                "curl: (22) https://user:s3cret-pass@example.test/trivy"
                "?token=tok_live_secret&X-Amz-Signature=abc123 failed"
            ),
        )
        result = harness.run("--trivy")
        output = result.stdout + result.stderr
        self.assertNotEqual(0, result.returncode, output)
        self.assertIn("trivy", output.lower())
        self.assertIn("curl: (22)", output)
        self.assertNotIn("s3cret-pass", output)
        self.assertNotIn("tok_live_secret", output)
        self.assertNotIn("X-Amz-Signature=abc123", output)
        self.assertLessEqual(harness.download_attempts(), 3)
        self.assertGreaterEqual(harness.download_attempts(), 3)

    def test_data_download_every_attempt_fails_names_item_and_cause(self):
        for item in ("db", "java-db"):
            with self.subTest(item=item):
                harness = _Harness(
                    self,
                    fail_always_item=item,
                    cause=(
                        "trivy: https://user:s3cret-pass@example.test/db"
                        "?token=tok_live_secret&X-Amz-Signature=abc123 failed"
                    ),
                )
                result = harness.run("--db")
                output = result.stdout + result.stderr
                self.assertNotEqual(0, result.returncode, output)
                self.assertIn(item, output)
                self.assertIn(f"{item} attempt 1 failed", output)
                self.assertIn(f"{item} attempt 2 failed", output)
                self.assertIn(f"{item} attempt 3 failed", output)
                self.assertIn("trivy:", output)
                self.assertNotIn("s3cret-pass", output)
                self.assertNotIn("tok_live_secret", output)
                self.assertNotIn("X-Amz-Signature=abc123", output)
                self.assertEqual(3, harness.item_attempts(item), output)

    def test_missing_semgrep_version_in_metadata_fails(self):
        harness = _Harness(self, omit_semgrep_metadata=True)
        result = harness.run("--semgrep")
        output = result.stdout + result.stderr
        self.assertNotEqual(0, result.returncode, output)
        self.assertIn("semgrep", output.lower())
        self.assertFalse(
            harness.scanner_started(),
            "Semgrep was treated as ready without its pinned version in the metadata",
        )

    def test_wrong_checksum_is_never_run(self):
        harness = _Harness(self, corrupt_archive=True)
        result = harness.run("--trivy")
        output = result.stdout + result.stderr
        self.assertNotEqual(0, result.returncode, output)
        self.assertIn("trivy", output.lower())
        self.assertFalse(harness.scanner_started(), "scanner started after a wrong checksum")
        self.assertEqual(1, harness.download_attempts(), "a wrong checksum must not be retried")

    def test_other_version_is_never_run(self):
        harness = _Harness(self, reported_version="0.0.1")
        result = harness.run("--trivy")
        output = result.stdout + result.stderr
        self.assertNotEqual(0, result.returncode, output)
        self.assertFalse(harness.scanner_started(), "a scanner of another version was started")

    def test_trivy_on_the_path_is_never_run(self):
        harness = _Harness(self)
        path_log = harness.work / "path-trivy.log"
        write_executable(
            harness.bindir / "trivy",
            "#!/bin/sh\n"
            f"printf '%s\\n' started >> {str(path_log)!r}\n"
            "echo 'Version: 0.75.0'\n"
            "exit 0\n",
        )
        result = harness.run("--db")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertFalse(path_log.is_file(), "PATH trivy was started")


class _Harness:
    def __init__(
        self,
        test: unittest.TestCase,
        *,
        fail_first: str | None = None,
        fail_always: bool = False,
        fail_always_item: str | None = None,
        cause: str = "download failed",
        corrupt_archive: bool = False,
        reported_version: str = TRIVY_VERSION,
        omit_semgrep_metadata: bool = False,
    ):
        self.work = Path(tempfile.mkdtemp(prefix="ensure-prep-"))
        test.addCleanup(lambda: shutil.rmtree(self.work, True))
        self.security = self.work / "security"
        (self.security / "tools").mkdir(parents=True)
        self.bindir = self.work / "bin"
        self.bindir.mkdir()
        self.log = self.work / "calls.log"
        self.mark = self.work / "scanner-started"
        self.attempts = self.work / "attempts"
        self.fail_first = fail_first
        self.fail_always = fail_always
        self.fail_always_item = fail_always_item
        self.cause = cause
        self.corrupt_archive = corrupt_archive
        self.reported_version = reported_version
        self.omit_semgrep_metadata = omit_semgrep_metadata
        self.trivy_bin = (
            "#!/bin/sh\n"
            f"printf '%s\\n' started >> {str(self.mark)!r}\n"
            f"printf '%s\\n' \"trivy $*\" >> {str(self.log)!r}\n"
            "item=\n"
            "echo \"$*\" | grep -q -- '--download-java-db-only' && item=java-db\n"
            "echo \"$*\" | grep -q -- '--download-db-only' && item=db\n"
            "if [ -n \"$item\" ]; then\n"
            f"  count_file={str(self.work)!r}/$item.attempts\n"
            "  count=0\n"
            "  if [ -f \"$count_file\" ]; then count=$(cat \"$count_file\"); fi\n"
            "  count=$((count + 1))\n"
            "  echo \"$count\" > \"$count_file\"\n"
            f"  if [ {str(self.fail_always).lower()} = true ]; then\n"
            f"    printf '%s\\n' {self.cause!r} >&2\n"
            "    exit 22\n"
            "  fi\n"
            f"  if [ -n {fail_always_item!r} ] && [ \"$item\" = {fail_always_item!r} ]; then\n"
            f"    printf '%s\\n' {self.cause!r} >&2\n"
            "    exit 22\n"
            "  fi\n"
            f"  if [ -n {fail_first!r} ] && [ \"$item\" = {fail_first!r} ] && [ \"$count\" -eq 1 ]; then\n"
            f"    printf '%s\\n' {self.cause!r} >&2\n"
            "    exit 22\n"
            "  fi\n"
            "fi\n"
            "if echo \"$*\" | grep -q -- '--download-db-only'; then\n"
            f"  mkdir -p '{self.security}/.tools/trivy-cache/db'\n"
            f"  printf '%s\\n' '{{\"UpdatedAt\":\"2026-12-27T00:00:00Z\"}}' > '{self.security}/.tools/trivy-cache/db/metadata.json'\n"
            "fi\n"
            "if echo \"$*\" | grep -q -- '--download-java-db-only'; then\n"
            f"  mkdir -p '{self.security}/.tools/trivy-cache/java-db'\n"
            f"  printf '%s\\n' '{{\"UpdatedAt\":\"2026-12-27T00:00:00Z\"}}' > '{self.security}/.tools/trivy-cache/java-db/metadata.json'\n"
            "fi\n"
            f"echo 'Version: {reported_version}'\n"
            "exit 0\n"
        ).encode()
        self.archive = _trivy_archive(self.trivy_bin)
        if corrupt_archive:
            self.archive = self.archive + b"tamper"
        self.wheel = b"semgrep-wheel-" + SEMGREP_VERSION.encode()
        self._write_script()
        self._write_standins()

    def _write_script(self) -> None:
        text = ENSURE.read_text(encoding="utf-8")
        archive_hash = _sha256(_trivy_archive(self.trivy_bin) if self.corrupt_archive else self.archive)
        binary_hash = _sha256(self.trivy_bin)
        wheel_hash = _sha256(self.wheel)
        replacements = {
            PLANNED_CHECKSUMS[0]: archive_hash,
            PLANNED_CHECKSUMS[1]: binary_hash,
            PLANNED_CHECKSUMS[2]: archive_hash,
            PLANNED_CHECKSUMS[3]: binary_hash,
            PLANNED_CHECKSUMS[4]: archive_hash,
            PLANNED_CHECKSUMS[5]: binary_hash,
            PLANNED_CHECKSUMS[6]: archive_hash,
            PLANNED_CHECKSUMS[7]: binary_hash,
            PLANNED_CHECKSUMS[8]: wheel_hash,
            PLANNED_CHECKSUMS[9]: wheel_hash,
            PLANNED_CHECKSUMS[10]: wheel_hash,
            PLANNED_CHECKSUMS[11]: wheel_hash,
        }
        for old, new in replacements.items():
            text = text.replace(old, new)
        dest = self.security / "tools" / "ensure_local_tools.sh"
        dest.write_text(text, encoding="utf-8")
        dest.chmod(dest.stat().st_mode | stat.S_IEXEC)
        self.script = dest

    def _write_standins(self) -> None:
        archive_path = self.work / "trivy.tgz"
        archive_path.write_bytes(self.archive)
        wheel_path = self.work / "semgrep.whl"
        wheel_path.write_bytes(self.wheel)
        installer = self.work / "install.sh"
        installer.write_text(
            "#!/bin/sh\n"
            "dest=\n"
            "while [ $# -gt 0 ]; do\n"
            "  if [ \"$1\" = \"-b\" ]; then dest=\"$2\"; shift 2; continue; fi\n"
            "  shift\n"
            "done\n"
            "mkdir -p \"$dest\"\n"
            f"cat > \"$dest/trivy\" << 'EOF'\n{self.trivy_bin.decode()}EOF\n"
            "chmod +x \"$dest/trivy\"\n",
            encoding="utf-8",
        )
        fail_first = self.fail_first or ""
        write_executable(
            self.bindir / "curl",
            "#!/bin/sh\n"
            f"printf '%s\\n' \"curl $*\" >> {str(self.log)!r}\n"
            "out=\n"
            "url=\n"
            "prev=\n"
            "for arg in \"$@\"; do\n"
            "  if [ \"$prev\" = \"-o\" ] || [ \"$prev\" = \"--output\" ]; then out=\"$arg\"; fi\n"
            "  case \"$arg\" in http*) url=\"$arg\" ;; esac\n"
            "  prev=\"$arg\"\n"
            "done\n"
            f"item=trivy\n"
            "echo \"$url\" | grep -qi semgrep && item=semgrep\n"
            "echo \"$url\" | grep -q java && item=java-db\n"
            "echo \"$url\" | grep -qi 'db' && [ \"$item\" != java-db ] && item=db\n"
            f"count_file={str(self.attempts)!r}\n"
            "count=0\n"
            "if [ -f \"$count_file\" ]; then count=$(cat \"$count_file\"); fi\n"
            "count=$((count + 1))\n"
            "echo \"$count\" > \"$count_file\"\n"
            f"item_count_file={str(self.work)!r}/curl-$item.attempts\n"
            "item_count=0\n"
            "if [ -f \"$item_count_file\" ]; then item_count=$(cat \"$item_count_file\"); fi\n"
            "item_count=$((item_count + 1))\n"
            "echo \"$item_count\" > \"$item_count_file\"\n"
            f"if [ {str(self.fail_always).lower()} = true ]; then\n"
            f"  printf '%s\\n' {self.cause!r} >&2\n"
            "  exit 22\n"
            "fi\n"
            f"if [ -n {fail_first!r} ] && [ \"$item\" = {fail_first!r} ] && [ \"$item_count\" -eq 1 ]; then\n"
            f"  printf '%s\\n' {self.cause!r} >&2\n"
            "  exit 22\n"
            "fi\n"
            "payload=\n"
            "echo \"$url\" | grep -q 'install.sh' && payload=install\n"
            "echo \"$url\" | grep -Eq '\\.whl|semgrep' && payload=wheel\n"
            "echo \"$url\" | grep -Eq 'tar.gz|tgz|trivy_' && payload=archive\n"
            "if [ \"$payload\" = install ]; then\n"
            f"  if [ -n \"$out\" ]; then cp {str(installer)!r} \"$out\"; else cat {str(installer)!r}; fi\n"
            "  exit 0\n"
            "fi\n"
            "if [ \"$payload\" = wheel ]; then\n"
            f"  if [ -n \"$out\" ]; then cp {str(wheel_path)!r} \"$out\"; else cat {str(wheel_path)!r}; fi\n"
            "  exit 0\n"
            "fi\n"
            f"if [ -n \"$out\" ]; then cp {str(archive_path)!r} \"$out\"; else cat {str(archive_path)!r}; fi\n"
            "exit 0\n",
        )
        write_executable(
            self.bindir / "pip",
            "#!/bin/sh\n"
            f"printf '%s\\n' \"pip $*\" >> {str(self.log)!r}\n"
            "exit 0\n",
        )
        write_executable(
            self.bindir / "sleep",
            "#!/bin/sh\nexit 0\n",
        )
        write_executable(
            self.bindir / "python3",
            "#!/bin/sh\n"
            "if [ \"$1\" = \"-m\" ] && [ \"$2\" = \"venv\" ]; then\n"
            "  mkdir -p \"$3/bin\"\n"
            f"  cp {str(self.bindir / 'pip')!r} \"$3/bin/pip\"\n"
            "  chmod +x \"$3/bin/pip\"\n"
            "  cat > \"$3/bin/semgrep\" << 'EOF'\n"
            "#!/bin/sh\n"
            f"printf '%s\\n' started >> {str(self.mark)!r}\n"
            f"echo {SEMGREP_VERSION}\n"
            "EOF\n"
            "  chmod +x \"$3/bin/semgrep\"\n"
            + (
                ""
                if self.omit_semgrep_metadata
                else (
                    "  mkdir -p \"$3/lib/python3.12/site-packages/"
                    f"semgrep-{SEMGREP_VERSION}.dist-info\"\n"
                    "  printf '%s\\n' "
                    f"'Version: {SEMGREP_VERSION}' > \"$3/lib/python3.12/site-packages/"
                    f"semgrep-{SEMGREP_VERSION}.dist-info/METADATA\"\n"
                )
            )
            + "  exit 0\n"
            "fi\n"
            "exec /usr/bin/python3 \"$@\"\n",
        )

    def run(self, flag: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["PATH"] = str(self.bindir) + os.pathsep + "/usr/bin:/bin"
        env["TMPDIR"] = str(self.work)
        return subprocess.run(
            ["bash", str(self.script), flag],
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            cwd=self.security,
        )

    def calls(self) -> str:
        return self.log.read_text(encoding="utf-8") if self.log.is_file() else ""

    def download_attempts(self) -> int:
        if not self.attempts.is_file():
            return 0
        return int(self.attempts.read_text(encoding="utf-8").strip() or "0")

    def item_attempts(self, item: str) -> int:
        path = self.work / f"{item}.attempts"
        if not path.is_file():
            return 0
        return int(path.read_text(encoding="utf-8").strip() or "0")

    def scanner_started(self) -> bool:
        return self.mark.is_file()


if __name__ == "__main__":
    unittest.main()
