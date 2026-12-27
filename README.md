# DevSecOps Pipeline — Security Gates in GitHub Actions

**Author:** Syed Ahmed Rizwan — MITS-AI (Master of Information Technology
Security – Artificial Intelligence in Security), Ontario Tech University,
graduating December 2027.

A small, complete DevSecOps pipeline: every push and pull request runs
SAST, dependency scanning, secret scanning, and a container image scan,
each configured to **fail the build** on findings — plus a stdlib-only
policy checker that fails the build if the workflow itself regresses
(broad permissions, unpinned actions, missing scanners, masked failures).

## What this does

The workflow in [`.github/workflows/devsecops.yml`](.github/workflows/devsecops.yml)
runs five jobs:

| Job | Tool | What it checks | Fail gate |
|---|---|---|---|
| Pipeline policy check | `policy/checker.py` (stdlib only) + unit tests | The workflow itself: least-privilege permissions, pinned actions, all scanners present, fail gates configured, no `continue-on-error` masking | Any policy violation exits non-zero |
| SAST | Bandit + Semgrep (custom rules in [`.semgrep.yml`](.semgrep.yml)) | Insecure code patterns in the shipped Python (`app/secure.py`, `app/main.py`, `policy/`) | Bandit `-ll` (medium severity and above); Semgrep `--error` |
| Dependency scan | pip-audit | Known vulnerabilities in `requirements.txt` / `requirements-dev.txt` | pip-audit exits non-zero on a known vulnerability |
| Secret scan | gitleaks ([`.gitleaks.toml`](.gitleaks.toml)) | Leaked credentials across the full git history (`fetch-depth: 0`) | gitleaks fails the job on a finding |
| Container scan | Docker build + Trivy | OS/library vulnerabilities in the built image | Trivy `exit-code: "1"` at `HIGH,CRITICAL` severity; runs only after the other jobs pass |

Pipeline-wide hardening:

- **Least-privilege token:** top-level and per-job `permissions: contents: read`
  — no job can write to the repository.
- **Pinned actions:** every `uses:` ref is a version tag, never a branch
  like `@main`; the policy checker enforces this.
- **Triggers:** push and pull requests to `main`/`my-work`, a weekly schedule (so
  newly disclosed vulnerabilities surface even without code changes), and
  manual dispatch. Superseded runs on the same ref are cancelled.

The sample app is a vulnerable-then-fixed teaching pair:
[`app/vulnerable.py`](app/vulnerable.py) shows SQL injection, a hardcoded
secret placeholder, unsafe `pickle` deserialization, and `shell=True`
command injection — each clearly labelled **DO NOT USE** — while
[`app/secure.py`](app/secure.py) implements the fixes (parameterized
queries, secret-from-environment, safe JSON parsing, salted password
hashing, path-traversal guard). [`docs/vuln-to-fix.md`](docs/vuln-to-fix.md)
walks through each fix and which scanner rule catches a regression. The
vulnerable file is never imported by the secure app, never copied into
the Docker image, and excluded from SAST targets so the pipeline gates
the code that actually ships.

## What I learned

- A scanner that only *reports* is easy to ignore; the value is in the
  fail gate — severity thresholds (`-ll`, `HIGH,CRITICAL`), `--error`,
  and exit codes are what turn findings into a blocked merge.
- Least privilege has to be explicit: GitHub's default workflow token is
  broader than most jobs need, so `permissions:` belongs at the top level
  *and* per job.
- Secret scanning needs full history (`fetch-depth: 0`), and allowlists
  are a liability — the one allowlist here is an exact path for a
  labelled placeholder, with the trade-off documented in the config.
- Pinning actions to tags (not branches) prevents a compromised or
  force-pushed upstream ref from silently changing what runs in CI;
  pinning to full commit SHAs would be the next step.
- Security tooling itself can regress, which is why the policy checker
  treats the workflow as code under test: a deliberately bad workflow
  fixture proves the checker catches `write-all`, unpinned actions,
  missing scanners, and masked failures.
- Excluding the teaching file from scans is a scoping decision that must
  be visible and enforced (Dockerfile copy list, import-isolation test),
  not just a comment.

## Real-world use

This is the shape of pipeline I would put in front of any small service:
shift-left checks on every pull request, a weekly rescan for new
advisories, and a container gate before anything is published. The same
pattern scales by adding SARIF upload to GitHub code scanning, branch
protection requiring these checks, Dependabot for action/dependency
updates, image signing/provenance (e.g. cosign/SLSA), and deployment
jobs that only run after the container gate passes. The policy-checker
idea generalizes too: encoding "our pipelines must always scan secrets
and never use `write-all`" as an automated check beats relying on code
review to notice.

## Architecture / how to run

```
.
├── .github/workflows/devsecops.yml   # the pipeline (5 jobs, fail gates)
├── .semgrep.yml                      # custom SAST rules
├── .bandit                           # Bandit config (YAML; -c expects YAML)
├── .gitleaks.toml                    # gitleaks config (1 narrow allowlist)
├── Dockerfile                        # slim, non-root, secure code only
├── app/
│   ├── vulnerable.py                 # DO NOT USE teaching examples
│   ├── secure.py                     # fixed implementations (stdlib only)
│   └── main.py                       # entrypoint the image runs
├── policy/checker.py                 # pipeline policy checker + CLI
├── docs/vuln-to-fix.md               # vulnerable → fixed walkthrough
├── requirements.txt                  # runtime deps: none (stdlib only)
├── requirements-dev.txt              # scanner tooling for CI
└── tests/                            # unittest suite + bad-workflow fixture
```

Run the tests and the policy checker locally (Python 3.12, no installs
needed — everything is stdlib):

```bash
python3 -m unittest discover -s tests -v
python3 -m policy.checker .github/workflows/devsecops.yml
python3 -m policy.checker tests/fixtures/bad-workflow.yml   # exits 1, by design
python3 -m policy.checker --json                            # machine-readable
```

Run the secure demo app, directly or in Docker:

```bash
python3 -m app.main
docker build -t devsecops-demo .
docker run --rm devsecops-demo
# optionally: docker run --rm -e APP_SECRET=placeholder devsecops-demo
```

Run the scanners locally (optional; these are what CI installs):

```bash
pip install -r requirements-dev.txt
bandit -c .bandit -ll -r app/secure.py app/main.py policy/ --exclude app/vulnerable.py
semgrep --config .semgrep.yml --error app/secure.py app/main.py policy/
pip-audit -r requirements.txt   # shipped deps: strict, no ignores
pip-audit -r requirements-dev.txt  # dev scanners: see CVE note below
```

## Scope and limitations (honest)

- **First GitHub run found two config bugs, since fixed:** `.bandit` was
  INI-style, but `bandit -c` expects YAML, so Bandit errored parsing its
  config; and the gitleaks allowlist used the newer `[[allowlists]]`
  syntax, which older gitleaks versions bundled with the action may not
  honour. `.bandit` is YAML now, Bandit also names
  `--exclude app/vulnerable.py` explicitly, and `.gitleaks.toml` uses the
  compatible singular `[allowlist]` form scoped to the exact teaching
  file and placeholder literal. The teaching file itself is unchanged in
  intent: still labelled DO NOT USE, still never shipped.
- **pip-audit and semgrep's pinned transitive deps:** semgrep pins
  `mcp==1.29.0` and `wcmatch==8.5.2`, which carry 7 known CVEs whose
  fixed versions conflict with semgrep's own pins (bumping them gives
  `ResolutionImpossible`). The shipped runtime audit
  (`requirements.txt`) stays strict with no ignores; the dev-tooling
  audit ignores exactly those 7 CVE IDs, documented in the workflow,
  so any new advisory still fails CI. Remove the ignores when semgrep
  allows the fixed versions.
- **The sample app is a teaching demo**, not a production service: an
  in-memory SQLite database, placeholder users, and no HTTP layer. Its
  job is to make each vulnerability and fix concrete and testable.
- **The policy checker parses workflow text, not full YAML** (stdlib-only
  by design). It catches the specific regressions listed above; it is not
  a general policy engine and could be fooled by sufficiently creative
  YAML. A production version would parse YAML properly (or use OPA/Conftest).
- **Actions are pinned to version tags, not commit SHAs**, and dev
  dependencies use minimum versions without a lockfile. Both are
  documented next steps (SHA pinning + Dependabot, pinned/locked deps).
- **The gitleaks allowlist** for `app/vulnerable.py` means a real secret
  pasted into that one file would not be flagged. That is why the file
  must only ever contain the labelled placeholder, and why it is excluded
  from the image.
- No real secrets appear anywhere in this project — only the labelled
  placeholder — and no scan results or metrics are claimed, because the
  pipeline results should be read from the Actions tab, not assumed.

## License

MIT — see [LICENSE](LICENSE).
