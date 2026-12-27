"""Pipeline policy checker for the DevSecOps GitHub Actions workflow.

Stdlib only, on purpose: the CI gate that checks the pipeline should not
itself need third-party installs. It therefore parses the workflow as
text with targeted checks rather than as full YAML. That is a deliberate
trade-off (see README limitations): it catches the regressions this
project cares about, but it is not a general YAML/policy engine.

Policies enforced:
  1. triggers            - push and pull_request triggers are present
  2. least-privilege     - a permissions block exists, is not write-all,
                           and grants no ``*: write`` scope
  3. actions-pinned      - every ``uses:`` ref is a version tag or a
                           full commit SHA (never a branch / latest)
  4. sast-present        - Bandit and Semgrep steps exist
  5. dependency-scan     - a pip-audit step exists
  6. secret-scan         - a gitleaks step exists, with full-history
                           checkout (fetch-depth: 0)
  7. container-scan      - a Trivy step exists
  8. fail-gates          - scanners are configured to fail the build:
                           Semgrep --error, Bandit -ll (medium+), Trivy
                           exit-code 1 at HIGH,CRITICAL severity
  9. no-masked-failures  - no ``continue-on-error: true`` anywhere, so a
                           scanner failure cannot be silently swallowed

CLI:
    python -m policy.checker [workflow.yml] [--json]

Exit codes: 0 = all policies pass, 1 = at least one policy failed,
2 = the workflow file could not be read.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Sequence

DEFAULT_WORKFLOW = ".github/workflows/devsecops.yml"

# A pinned ref is a version tag (v4, v4.2.2, 0.28.0) or a 40-char SHA.
_PINNED_REF = re.compile(r"^(v?\d+(\.\d+){0,3}|[0-9a-f]{40})$")
_USES_LINE = re.compile(r"^\s*-?\s*uses:\s*(\S+)\s*$", re.MULTILINE)


@dataclass
class PolicyResult:
    name: str
    passed: bool
    detail: str


def _check_triggers(text: str) -> PolicyResult:
    missing = [t for t in ("push:", "pull_request:") if t not in text]
    if missing:
        return PolicyResult("triggers", False, f"missing trigger(s): {', '.join(missing)}")
    return PolicyResult("triggers", True, "push and pull_request triggers present")


def _check_least_privilege(text: str) -> PolicyResult:
    if "permissions:" not in text:
        return PolicyResult(
            "least-privilege", False,
            "no permissions block (default token permissions are too broad)",
        )
    if re.search(r"permissions:\s*write-all\b", text):
        return PolicyResult("least-privilege", False, "permissions: write-all is forbidden")
    write_scopes = re.findall(r"^\s+([\w-]+):\s*write\s*$", text, re.MULTILINE)
    if write_scopes:
        return PolicyResult(
            "least-privilege", False,
            f"write scope(s) granted: {', '.join(sorted(set(write_scopes)))}",
        )
    return PolicyResult("least-privilege", True, "permissions are read-only")


def _check_actions_pinned(text: str) -> PolicyResult:
    uses = _USES_LINE.findall(text)
    if not uses:
        return PolicyResult("actions-pinned", False, "no actions found (uses: lines missing)")
    unpinned = []
    for ref in uses:
        if ref.startswith("./"):  # local action in the same repo
            continue
        if "@" not in ref:
            unpinned.append(ref)
            continue
        version = ref.rsplit("@", 1)[1]
        if not _PINNED_REF.match(version):
            unpinned.append(ref)
    if unpinned:
        return PolicyResult(
            "actions-pinned", False,
            f"unpinned action(s): {', '.join(unpinned)}",
        )
    return PolicyResult(
        "actions-pinned", True, f"all {len(uses)} action(s) pinned to a tag or SHA"
    )


def _present(name: str, text: str, needles: Sequence[str], label: str) -> PolicyResult:
    missing = [n for n in needles if n.lower() not in text.lower()]
    if missing:
        return PolicyResult(name, False, f"missing {label}: {', '.join(missing)}")
    return PolicyResult(name, True, f"{label} present")


def _check_secret_scan(text: str) -> PolicyResult:
    if "gitleaks" not in text.lower():
        return PolicyResult("secret-scan", False, "no gitleaks step found")
    if not re.search(r"fetch-depth:\s*0\b", text):
        return PolicyResult(
            "secret-scan", False,
            "gitleaks present but checkout lacks fetch-depth: 0 "
            "(history would not be scanned)",
        )
    return PolicyResult("secret-scan", True, "gitleaks with full-history checkout")


def _check_fail_gates(text: str) -> PolicyResult:
    problems = []
    if "--error" not in text:
        problems.append("semgrep missing --error")
    if not re.search(r"bandit\b[^\n]*\s-ll\b", text):
        problems.append("bandit missing -ll severity gate")
    if not re.search(r"exit-code:\s*[\"']?1[\"']?\s*$", text, re.MULTILINE):
        problems.append("trivy missing exit-code 1")
    severity = re.search(r"severity:\s*([A-Z,]+)", text)
    if not severity or "HIGH" not in severity.group(1) or "CRITICAL" not in severity.group(1):
        problems.append("trivy severity gate must include HIGH,CRITICAL")
    if problems:
        return PolicyResult("fail-gates", False, "; ".join(problems))
    return PolicyResult(
        "fail-gates", True,
        "semgrep --error, bandit -ll, trivy exit-code 1 at HIGH,CRITICAL",
    )


def _check_no_masked_failures(text: str) -> PolicyResult:
    if re.search(r"continue-on-error:\s*true\b", text):
        return PolicyResult(
            "no-masked-failures", False,
            "continue-on-error: true would swallow a scanner failure",
        )
    return PolicyResult("no-masked-failures", True, "no continue-on-error masking")


def check_workflow_text(text: str) -> List[PolicyResult]:
    """Run every policy against workflow YAML text."""
    return [
        _check_triggers(text),
        _check_least_privilege(text),
        _check_actions_pinned(text),
        _present("sast", text, ["bandit", "semgrep"], "SAST (bandit + semgrep)"),
        _present("dependency-scan", text, ["pip-audit"], "pip-audit step"),
        _check_secret_scan(text),
        _present("container-scan", text, ["trivy"], "trivy step"),
        _check_fail_gates(text),
        _check_no_masked_failures(text),
    ]


def check_workflow_file(path: Path) -> List[PolicyResult]:
    return check_workflow_text(Path(path).read_text(encoding="utf-8"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check a GitHub Actions workflow against pipeline policy."
    )
    parser.add_argument(
        "workflow", nargs="?", default=DEFAULT_WORKFLOW,
        help=f"workflow YAML to check (default: {DEFAULT_WORKFLOW})",
    )
    parser.add_argument("--json", action="store_true", help="emit JSON results")
    args = parser.parse_args(argv)

    try:
        results = check_workflow_file(Path(args.workflow))
    except OSError as exc:
        print(f"error: cannot read {args.workflow}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for result in results:
            status = "PASS" if result.passed else "FAIL"
            print(f"[{status}] {result.name}: {result.detail}")
        passed = sum(1 for r in results if r.passed)
        print(f"\n{passed}/{len(results)} policies passed for {args.workflow}")

    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
