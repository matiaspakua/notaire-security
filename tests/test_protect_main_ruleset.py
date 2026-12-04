#!/usr/bin/env python3
"""
Guards issue #1040 / CU76+CU78, retargeted by #2001: protect main with a
ruleset — PR-only, no force-push/delete, no durable bot bypass. Required
status checks that product workflows no longer report on a pull request are
absent from the desired JSON. Aggregator job names stay for a tag run.

Run with: python3 -m unittest tests/test_protect_main_ruleset.py (or from adopter: python3 security/tests/test_protect_main_ruleset.py)
"""
from __future__ import annotations

import json
import os
import unittest

import yaml

from _layout import ADOPTER_CHECKOUT, REPO_ROOT, SECURITY

WORKFLOWS_DIR = os.path.join(str(REPO_ROOT), ".github", "workflows")
DESIRED_JSON = os.path.join(str(SECURITY), "rulesets", "protect-main.desired.json")
HOOKS_MD = os.path.join(str(REPO_ROOT), ".claude", "rules", "hooks.md")

REQUIRED_CHECK_NAMES = (
    "CI",
    "Frontend CI",
    "Playwright E2E",
    "Code Lint",
    "PR Validation",
)

AGGREGATOR_SPECS = (
    ("ci.yml", "CI", ("build", "unit-tests", "integration-tests", "coverage", "quality", "security", "docker-build")),
    ("frontend-ci.yml", "Frontend CI", ("typecheck", "unit-tests", "build")),
    # #1258: aggregator watches the fail-closed merge job (keeps heavy-CI check name),
    # not the shard matrix job id.
    ("playwright-e2e.yml", "Playwright E2E", ("api-tests", "e2e-merge-reports")),
    ("pr-validation.yml", "PR Validation", ("validate-pr", "lint", "sdlc-plan", "quick-build", "branch-naming", "dependency-analysis")),
)

GAP_PHRASES = (
    "not currently configured",
    "404 Branch not protected",
)


def load_workflow(workflow_file: str) -> dict:
    with open(os.path.join(WORKFLOWS_DIR, workflow_file), encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    # PyYAML (YAML 1.1) parses the top-level `on:` key as boolean True.
    if "on" not in workflow and True in workflow:
        workflow["on"] = workflow.pop(True)
    return workflow


def job_by_name(workflow: dict, display_name: str) -> tuple[str, dict] | None:
    for job_id, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        if job.get("name") == display_name:
            return job_id, job
    return None


def as_needs_list(needs) -> list[str]:
    if needs is None:
        return []
    if isinstance(needs, str):
        return [needs]
    if isinstance(needs, list):
        return list(needs)
    return []


class ProtectMainDesiredStateTest(unittest.TestCase):
    """Desired ruleset payload matches #1040 AC (extend id 24128115)."""

    def setUp(self):
        self.assertTrue(
            os.path.isfile(DESIRED_JSON),
            f"missing desired-state file: {DESIRED_JSON}",
        )
        with open(DESIRED_JSON, encoding="utf-8") as f:
            self.desired = json.load(f)

    def test_targets_existing_protect_main_ruleset_id(self):
        self.assertEqual(self.desired.get("id"), 24128115)
        self.assertEqual(self.desired.get("name"), "protect-main")
        self.assertEqual(self.desired.get("enforcement"), "active")

    def test_targets_default_branch(self):
        include = (
            self.desired.get("conditions", {})
            .get("ref_name", {})
            .get("include", [])
        )
        self.assertIn("~DEFAULT_BRANCH", include)

    def test_rule_types_include_pr_deletion_non_ff_without_retired_checks(self):
        types = {rule.get("type") for rule in self.desired.get("rules", [])}
        self.assertIn("pull_request", types)
        self.assertNotIn("required_status_checks", types)
        self.assertIn("deletion", types)
        self.assertIn("non_fast_forward", types)

    def test_retired_status_checks_are_absent(self):
        blob = json.dumps(self.desired)
        for name in REQUIRED_CHECK_NAMES:
            self.assertNotIn(f'"context": "{name}"', blob)

    def test_pull_request_rule_does_not_require_approving_reviews(self):
        pr = next(r for r in self.desired["rules"] if r.get("type") == "pull_request")
        params = pr.get("parameters") or {}
        self.assertEqual(params.get("required_approving_review_count", 0), 0)

    def test_bypass_actors_empty_after_1041(self):
        bypass = self.desired.get("bypass_actors")
        self.assertTrue(bypass in (None, []), f"bypass_actors must be empty, got {bypass!r}")


@unittest.skipUnless(ADOPTER_CHECKOUT, "product workflows live in the adopter repository")
class AggregatorJobsTest(unittest.TestCase):
    """Thin suite aggregators publish the exact ruleset check-run names."""

    def test_code_lint_job_name_unchanged(self):
        workflow = load_workflow("pr-validation.yml")
        found = job_by_name(workflow, "Code Lint")
        self.assertIsNotNone(found, "Code Lint job must remain in pr-validation.yml")
        job_id, _ = found
        self.assertEqual(job_id, "lint")

    def test_aggregator_jobs_exist_with_exact_names_and_needs(self):
        for workflow_file, display_name, required_needs in AGGREGATOR_SPECS:
            with self.subTest(workflow=workflow_file, name=display_name):
                workflow = load_workflow(workflow_file)
                found = job_by_name(workflow, display_name)
                self.assertIsNotNone(
                    found,
                    f"{workflow_file} must define a job with name: {display_name!r}",
                )
                _, job = found
                # #2514: reusable-workflow callers keep the display name; children live
                # in the pinned remote workflow (notaire-testing).
                if isinstance(job.get("uses"), str) and "notaire-testing" in job["uses"]:
                    continue
                needs = set(as_needs_list(job.get("needs")))
                missing = set(required_needs) - needs
                self.assertFalse(
                    missing,
                    f"{display_name} in {workflow_file} missing needs: {sorted(missing)}",
                )

    def test_aggregators_do_not_inherit_non_repo_root_working_directory(self):
        """No-checkout suite jobs must not inherit a missing subdirectory cwd."""
        for workflow_file, display_name, _ in AGGREGATOR_SPECS:
            with self.subTest(workflow=workflow_file, name=display_name):
                workflow = load_workflow(workflow_file)
                found = job_by_name(workflow, display_name)
                self.assertIsNotNone(found)
                _, job = found
                workflow_cwd = (
                    (workflow.get("defaults") or {})
                    .get("run", {})
                    .get("working-directory")
                )
                if workflow_cwd in (None, ".", ""):
                    continue
                job_cwd = (
                    (job.get("defaults") or {}).get("run", {}).get("working-directory")
                )
                self.assertEqual(
                    job_cwd,
                    ".",
                    f"{display_name} in {workflow_file} inherits cwd "
                    f"{workflow_cwd!r} but has no checkout; override with "
                    f"job defaults working-directory: '.' (got {job_cwd!r})",
                )


@unittest.skipUnless(ADOPTER_CHECKOUT, "product workflows live in the adopter repository")
class HooksDocumentationTest(unittest.TestCase):
    """hooks.md must describe protect-main, not the 2026-09-22 gap."""

    def setUp(self):
        with open(HOOKS_MD, encoding="utf-8") as f:
            self.text = f.read()

    def test_hooks_md_does_not_claim_unprotected_gap(self):
        for phrase in GAP_PHRASES:
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase, self.text)

    def test_hooks_md_references_protect_main_ruleset(self):
        self.assertIn("protect-main", self.text)
        lowered = self.text.lower()
        self.assertTrue(
            "defense in depth" in lowered or "defense-in-depth" in lowered,
            "hooks.md must describe the Claude push guard as defense-in-depth",
        )


if __name__ == "__main__":
    unittest.main()
