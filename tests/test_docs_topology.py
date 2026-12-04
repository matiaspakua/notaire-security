#!/usr/bin/env python3
"""Tests for standalone documentation, broken-path guard, and AGENTS.md.

Run with: python3 -m unittest tests/test_docs_topology.py
"""

from __future__ import annotations

import posixpath
import re
import subprocess
import unittest
from pathlib import Path, PurePosixPath

from _layout import SECURITY

MARKDOWN_LINK = re.compile(r"(?<!!)\[[^]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)")
CALL = re.compile(r"\b(?:bash|sh|python3)\s+([A-Za-z0-9_./-]+)")


def _ignored(target: str) -> bool:
    return (
        not target
        or target.startswith(("#", "http://", "https://", "mailto:"))
        or any(token in target for token in ("*", "{", "${"))
    )


def _tracked_index() -> tuple[set[str], set[str]]:
    if (SECURITY / ".git").exists():
        out = subprocess.run(
            ["git", "-C", str(SECURITY), "ls-files"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.splitlines()
    else:
        out = [
            p.relative_to(SECURITY).as_posix()
            for p in SECURITY.rglob("*")
            if p.is_file() and not any(part in {".git", ".tools", "__pycache__"} for part in p.parts)
        ]
    files = {line for line in out if line}
    directories: set[str] = set()
    for file in files:
        parts = PurePosixPath(file).parts
        directories.update("/".join(parts[:idx]) for idx in range(1, len(parts)))
    return files, directories


def _resolve(target: str, base: str, files: set[str], directories: set[str]) -> bool:
    target = target.split("#", 1)[0]
    clean = target[2:] if target.startswith("./") else target
    candidate = (PurePosixPath(base).parent / clean).as_posix() if base else clean
    candidate = posixpath.normpath(candidate)
    return candidate in files or candidate in directories


class DocsTopologyTest(unittest.TestCase):
    def test_markdown_links_and_calls_resolve_in_this_repository(self):
        files, directories = _tracked_index()
        findings: list[str] = []
        for rel in sorted(files):
            path = PurePosixPath(rel)
            if path.suffix != ".md" or "000-archive" in path.parts or "archive" in path.parts:
                continue
            content = (SECURITY / rel).read_text(encoding="utf-8")
            fenced = False
            for lineno, line in enumerate(content.splitlines(), 1):
                if line.strip().startswith("```"):
                    fenced = not fenced
                    continue
                if fenced:
                    continue
                for match in MARKDOWN_LINK.finditer(line):
                    target = match.group(1)
                    if not _ignored(target) and not _resolve(target, rel, files, directories):
                        findings.append(f"{rel}:{lineno}: link -> {target}")
                for match in CALL.finditer(line):
                    target = match.group(1)
                    if ("/" in target or target.endswith((".py", ".sh"))) and not _ignored(target):
                        if not _resolve(target, "", files, directories):
                            findings.append(f"{rel}:{lineno}: call -> {target}")
        self.assertEqual([], findings, "Broken markdown links/calls:\n" + "\n".join(findings))

    def test_agents_md_states_authority_rules_verify_and_seams(self):
        agents_path = SECURITY / "AGENTS.md"
        self.assertTrue(agents_path.is_file(), "AGENTS.md must exist")
        text = agents_path.read_text(encoding="utf-8")
        self.assertIn("https://github.com/matiaspakua/notaire/blob/main/CONSTITUTION.md", text)
        self.assertIn("https://github.com/matiaspakua/notaire/blob/main/AGENTS.md", text)
        for token in (
            "verify.sh",
            "NOTAIRE_APP_ROOT",
            "Conventional Commits",
            "Trivy",
            "CodeQL",
        ):
            self.assertIn(token, text, f"AGENTS.md missing required topic: {token}")
        self.assertRegex(text, r"(?i)tests?\s+first")
        self.assertRegex(text, r"(?i)secret\s+scan")
        self.assertRegex(text, r"(?i)image[- ]pin")

    def test_agents_md_paths_exist(self):
        agents_path = SECURITY / "AGENTS.md"
        self.assertTrue(agents_path.is_file(), "AGENTS.md must exist")
        text = agents_path.read_text(encoding="utf-8")
        missing: list[str] = []
        adopter_prefixes = ("security/", "infra/", "reports/", "notaire/", "infrastructure/", "notaire-testing/")
        for token in re.findall(r"`([^`\n]+)`", text):
            if " " in token or token.startswith(("http://", "https://", "$", "/", "<", "-")):
                continue
            if any(ch in token for ch in ("*", "{", "}", "<", ">", ":")):
                continue
            if token.startswith(adopter_prefixes):
                continue
            if "/" in token or token.endswith((".py", ".sh", ".md", ".yml", ".yaml", ".jsonc")):
                candidate = SECURITY / token.rstrip("/")
                if not candidate.exists():
                    missing.append(token)
        self.assertEqual([], missing, f"AGENTS.md references non-existent paths: {missing}")

    def test_readme_module_and_contract_name_the_four_repositories(self):
        docs = [
            SECURITY / "README.md",
            SECURITY / "MODULE.md",
            SECURITY / "docs" / "SECURITY-FLEET-CONTRACT.md",
        ]
        for doc in docs:
            self.assertTrue(doc.is_file(), f"missing {doc.name}")
            text = doc.read_text(encoding="utf-8")
            for repo in ("notaire", "infrastructure", "notaire-security", "notaire-testing"):
                self.assertIn(repo, text, f"{doc.name} must name {repo}")
            for ref in ("infra/", "security/"):
                self.assertIn(ref, text, f"{doc.name} must describe submodule path {ref}")


if __name__ == "__main__":
    unittest.main()
