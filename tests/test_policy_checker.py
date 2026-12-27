"""Tests for the pipeline policy checker (stdlib unittest)."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policy.checker import check_workflow_file, check_workflow_text, main  # noqa: E402

GOOD_WORKFLOW = ROOT / ".github" / "workflows" / "devsecops.yml"
BAD_WORKFLOW = ROOT / "tests" / "fixtures" / "bad-workflow.yml"


def by_name(results):
    return {r.name: r for r in results}


class TestProvidedWorkflow(unittest.TestCase):
    def test_provided_workflow_passes_all_policies(self):
        results = check_workflow_file(GOOD_WORKFLOW)
        failures = [r for r in results if not r.passed]
        self.assertEqual(failures, [], f"unexpected failures: {failures}")

    def test_cli_exit_zero_on_provided_workflow(self):
        self.assertEqual(main([str(GOOD_WORKFLOW)]), 0)

    def test_cli_json_output(self):
        proc = subprocess.run(
            [sys.executable, "-m", "policy.checker", str(GOOD_WORKFLOW), "--json"],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload)
        self.assertTrue(all(item["passed"] for item in payload))


class TestBadWorkflowFixture(unittest.TestCase):
    def test_bad_workflow_fails(self):
        results = by_name(check_workflow_file(BAD_WORKFLOW))
        for name in (
            "triggers",            # no pull_request trigger
            "least-privilege",     # permissions: write-all
            "actions-pinned",      # actions/checkout@main
            "sast",                # no bandit/semgrep
            "dependency-scan",     # no pip-audit
            "secret-scan",         # no gitleaks
            "container-scan",      # no trivy
            "fail-gates",          # no severity gates
            "no-masked-failures",  # continue-on-error: true
        ):
            self.assertFalse(results[name].passed, f"{name} should fail")

    def test_cli_exit_one_on_bad_workflow(self):
        self.assertEqual(main([str(BAD_WORKFLOW)]), 1)

    def test_cli_exit_two_on_missing_file(self):
        self.assertEqual(main([str(ROOT / "does-not-exist.yml")]), 2)


class TestIndividualPolicies(unittest.TestCase):
    def test_write_scope_is_rejected(self):
        text = "permissions:\n  contents: write\n"
        result = by_name(check_workflow_text(text))["least-privilege"]
        self.assertFalse(result.passed)

    def test_missing_permissions_is_rejected(self):
        result = by_name(check_workflow_text("name: x\n"))["least-privilege"]
        self.assertFalse(result.passed)

    def test_unpinned_and_branch_actions_are_rejected(self):
        for ref in ("actions/checkout@main", "actions/checkout@latest",
                    "actions/checkout"):
            text = f"steps:\n  - uses: {ref}\n"
            result = by_name(check_workflow_text(text))["actions-pinned"]
            self.assertFalse(result.passed, ref)

    def test_tag_and_sha_actions_are_accepted(self):
        sha = "a" * 40
        text = (
            "steps:\n"
            "  - uses: actions/checkout@v4\n"
            "  - uses: aquasecurity/trivy-action@0.28.0\n"
            f"  - uses: actions/setup-python@{sha}\n"
        )
        result = by_name(check_workflow_text(text))["actions-pinned"]
        self.assertTrue(result.passed, result.detail)

    def test_gitleaks_without_full_history_is_rejected(self):
        text = "steps:\n  - uses: gitleaks/gitleaks-action@v2\n"
        result = by_name(check_workflow_text(text))["secret-scan"]
        self.assertFalse(result.passed)


if __name__ == "__main__":
    unittest.main()
