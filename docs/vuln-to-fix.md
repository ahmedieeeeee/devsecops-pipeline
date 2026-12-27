# Vulnerable → fixed: what each demo shows

`app/vulnerable.py` is a labelled teaching file (**DO NOT USE**). It is
never imported by the secure app, never copied into the Docker image, and
excluded from the SAST scan targets in CI — the pipeline gates the code
that actually ships (`app/secure.py`, `app/main.py`, `policy/`). Each
anti-pattern below maps to a fix in `app/secure.py` and to the scanner
rule that is meant to catch a regression.

## 1. SQL injection → parameterized queries

- **Vulnerable:** `find_user_vulnerable()` builds SQL with an f-string, so
  a username like `' OR '1'='1` changes the meaning of the query.
- **Fix:** `find_user()` uses a `?` placeholder and passes the username as
  a parameter. The driver sends it as data, never as SQL, so the same
  input simply matches no row (covered by a test).
- **Caught by:** Bandit (B608, hardcoded SQL expressions) and the custom
  Semgrep rule `sql-built-by-string-formatting`.

## 2. Hardcoded secret → secret from the environment

- **Vulnerable:** `HARDCODED_SECRET_PLACEHOLDER` sits in source. The value
  here is a placeholder, not a real credential, but a real secret in git
  history must be treated as leaked forever, even after deletion.
- **Fix:** `get_secret_from_env()` reads the secret from the environment
  (in production: injected by a secret manager / platform secret store),
  fails closed with a clear error when it is missing, and never logs the
  value. `app/main.py` prints only whether a secret is configured.
- **Caught by:** gitleaks in CI (with one narrow allowlist for the exact
  teaching-file path and exact placeholder literal, in the compatible
  singular `[allowlist]` syntax — see `.gitleaks.toml`; the demo line also
  carries an inline `gitleaks:allow` comment), Bandit (B105/B106
  hardcoded password checks), and the custom Semgrep rule
  `hardcoded-secret-assignment`.

## 3. Unsafe deserialization → safe parsing

- **Vulnerable:** `load_session_vulnerable()` calls `pickle.loads()` on raw
  bytes. Unpickling attacker-controlled data executes arbitrary code.
- **Fix:** `parse_config_json()` parses JSON instead. JSON expresses only
  plain data, so parsing cannot execute code; the helper also enforces a
  size limit and requires a top-level object before trusting the value.
  (For YAML the equivalent fix is `yaml.safe_load`, never `yaml.load`.)
- **Caught by:** Bandit (B301, pickle) and the custom Semgrep rules
  `unsafe-pickle-deserialization` / `unsafe-yaml-load`.

## 4. Command injection → argument lists, no shell

- **Vulnerable:** `ping_host_vulnerable()` interpolates input into a
  `shell=True` command string, so `host` can smuggle in extra commands
  with `;` or `&&`.
- **Fix:** the secure app has no shell-out at all — the safest fix is not
  needing the feature. Where a subprocess is genuinely required, pass an
  argument list (`subprocess.run(["ping", "-c", "1", host])`) with the
  default `shell=False` and validate the input.
- **Caught by:** Bandit (B602/B605, shell) and the custom Semgrep rule
  `subprocess-shell-true`.

## Extra hardening shown in the secure app

- `hash_password()` / `verify_password()`: PBKDF2-HMAC-SHA256 with a
  per-password random salt and constant-time comparison. A production
  system would normally use argon2/bcrypt via a maintained library.
- `safe_join()`: rejects absolute paths and `..` traversal outside a base
  directory.
- Dockerfile: slim base image, dedicated non-root user, and only the
  secure modules copied in — the vulnerable file cannot ship by accident.

## Why the teaching file does not fail CI

`app/vulnerable.py` would fail SAST and secret scanning by design — that
is the point of the demo. CI therefore scopes the gates to the shipped
code, visibly and narrowly:

- **Bandit** scans `app/secure.py`, `app/main.py`, and `policy/`, and the
  workflow also passes `--exclude app/vulnerable.py`. `.bandit` is YAML
  because `bandit -c` parses YAML config (an INI-style file caused the
  first CI failure).
- **Semgrep** scans the same shipped-code targets with `--error`.
- **gitleaks** scans full history with one allowlist: the exact path
  `app/vulnerable.py` and the exact placeholder literal, using singular
  `[allowlist]` syntax so older scanner versions honour it.
- The file is never imported by the secure app (a test enforces this)
  and never copied into the Docker image, so excluding it from scan
  targets does not weaken the shipped artifact. A real secret must never
  be pasted into it — the allowlist would hide it.
