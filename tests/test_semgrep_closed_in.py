#!/usr/bin/env python3
"""Semgrep runs closed in: settings, log and cache under TMPDIR (#2611, NOTA-1)."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

from _layout import SECURITY

RUNNER = SECURITY / "run_gates.py"
CODEQL = (
    "name: codeql\n"
    "jobs:\n"
    "  analyze:\n"
    "    steps:\n"
    "      - uses: github/codeql-action/analyze@v3\n"
)


def load_module():
    spec = importlib.util.spec_from_file_location("run_gates_closed_in", RUNNER)
    module = importlib.util.module_from_spec(spec)
    sys.modules["run_gates_closed_in"] = module
    spec.loader.exec_module(module)
    return module


def write_fake_semgrep(path: Path, log: Path) -> None:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        f"log = {str(log)!r}\n"
        "payload = {\n"
        "    'argv': sys.argv[1:],\n"
        "    'TMPDIR': os.environ.get('TMPDIR'),\n"
        "    'SSL_CERT_FILE': os.environ.get('SSL_CERT_FILE'),\n"
        "    'SEMGREP_SETTINGS_FILE': os.environ.get('SEMGREP_SETTINGS_FILE'),\n"
        "    'SEMGREP_LOG_FILE': os.environ.get('SEMGREP_LOG_FILE'),\n"
        "    'SEMGREP_VERSION_CACHE_PATH': os.environ.get('SEMGREP_VERSION_CACHE_PATH'),\n"
        "    'SEMGREP_ENABLE_VERSION_CHECK': os.environ.get('SEMGREP_ENABLE_VERSION_CHECK'),\n"
        "    'SEMGREP_SEND_METRICS': os.environ.get('SEMGREP_SEND_METRICS'),\n"
        "}\n"
        "with open(log, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(payload) + '\\n')\n"
        "if any('fixtures/bad' in a or a.endswith('bad') for a in sys.argv):\n"
        "    print('{\"results\":[{\"check_id\":\"notaire-log-password-value\"}]}')\n"
        "    raise SystemExit(1)\n"
        "print('{\"results\":[]}')\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def product_tree(root: Path) -> Path:
    workflow = root / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "codeql.yml").write_text(CODEQL, encoding="utf-8")
    (root / "README.md").write_text("clean\n", encoding="utf-8")
    return root


def _under(path: str | None, root: Path) -> bool:
    if not path:
        return False
    try:
        Path(path).resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


class SemgrepClosedInTest(unittest.TestCase):
    def setUp(self):
        self.gates = load_module()
        self.work = Path(tempfile.mkdtemp(prefix="semgrep-closed-"))
        self.addCleanup(shutil.rmtree, self.work, True)

    def _run_sast(self, tmpdir: Path) -> list[dict]:
        log = tmpdir / "semgrep-env.jsonl"
        binary = tmpdir / "semgrep"
        write_fake_semgrep(binary, log)
        repo = product_tree(tmpdir / "repo")
        previous = os.environ.get("TMPDIR")
        os.environ["TMPDIR"] = str(tmpdir)
        try:
            self.gates.assess_sast(repo, str(binary))
        finally:
            if previous is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = previous
        if not log.is_file():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    def test_real_semgrep_fails_closed_in(self):
        tmpdir = self.work / "one"
        tmpdir.mkdir()
        records = self._run_sast(tmpdir)
        self.assertTrue(records, "assess_sast did not invoke semgrep")
        env = self.gates.SEMGREP_ENV
        self.assertEqual("0", env.get("SEMGREP_ENABLE_VERSION_CHECK"), env)
        self.assertTrue(env.get("SSL_CERT_FILE"), "SSL_CERT_FILE is not set for closed-in Semgrep")
        self.assertTrue(Path(env["SSL_CERT_FILE"]).is_file(), env.get("SSL_CERT_FILE"))
        for record in records:
            self.assertEqual("0", record["SEMGREP_ENABLE_VERSION_CHECK"], record)
            self.assertTrue(record["SSL_CERT_FILE"], record)
            for key in ("SEMGREP_SETTINGS_FILE", "SEMGREP_LOG_FILE", "SEMGREP_VERSION_CACHE_PATH"):
                self.assertTrue(
                    _under(record[key], tmpdir),
                    f"{key}={record[key]!r} is not under TMPDIR {tmpdir}",
                )

    def test_two_runs_with_own_tmpdir_do_not_share_files(self):
        first = self.work / "run-a"
        second = self.work / "run-b"
        first.mkdir()
        second.mkdir()
        a = self._run_sast(first)
        b = self._run_sast(second)
        self.assertTrue(a and b)
        paths_a = {
            a[0]["SEMGREP_SETTINGS_FILE"],
            a[0]["SEMGREP_LOG_FILE"],
            a[0]["SEMGREP_VERSION_CACHE_PATH"],
        }
        paths_b = {
            b[0]["SEMGREP_SETTINGS_FILE"],
            b[0]["SEMGREP_LOG_FILE"],
            b[0]["SEMGREP_VERSION_CACHE_PATH"],
        }
        self.assertTrue(all(paths_a), a[0])
        self.assertTrue(all(paths_b), b[0])
        self.assertTrue(paths_a.isdisjoint(paths_b), (paths_a, paths_b))
        self.assertTrue(all(_under(path, first) for path in paths_a), paths_a)
        self.assertTrue(all(_under(path, second) for path in paths_b), paths_b)


if __name__ == "__main__":
    unittest.main()
