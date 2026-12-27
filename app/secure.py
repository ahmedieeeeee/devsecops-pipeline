"""Secure counterpart to app/vulnerable.py (stdlib only).

Each function here is the fixed version of a teaching example in
vulnerable.py. This module must never import the vulnerable module;
tests/test_secure_app.py enforces that.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from pathlib import Path
from typing import Mapping, Optional, Tuple

MAX_CONFIG_BYTES = 10_000
_PBKDF2_ITERATIONS = 200_000


def get_secret_from_env(
    name: str = "APP_SECRET",
    environ: Optional[Mapping[str, str]] = None,
) -> str:
    """Return a secret from the environment, failing closed if absent.

    The value is never logged or included in the error message. In a real
    deployment the environment value would come from a secret manager or
    the platform's secret store, not from source code.
    """
    env = os.environ if environ is None else environ
    value = env.get(name, "")
    if not value.strip():
        raise RuntimeError(
            f"required secret environment variable {name!r} is not set"
        )
    return value


def create_demo_db() -> sqlite3.Connection:
    """Create an in-memory demo database with two placeholder users."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT)"
    )
    conn.executemany(
        "INSERT INTO users (username, email) VALUES (?, ?)",
        [
            ("alice", "alice@example.com"),
            ("bob", "bob@example.com"),
        ],
    )
    conn.commit()
    return conn


def find_user(
    conn: sqlite3.Connection, username: str
) -> Optional[Tuple[int, str, str]]:
    """Look up a user with a parameterized query.

    The ``?`` placeholder means the database driver sends ``username`` as
    data, never as SQL, so input like  ' OR '1'='1  simply matches no row.
    """
    if not isinstance(username, str) or not username.strip():
        raise ValueError("username must be a non-empty string")
    if len(username) > 128:
        raise ValueError("username is too long")
    cursor = conn.execute(
        "SELECT id, username, email FROM users WHERE username = ?",
        (username.strip(),),
    )
    row = cursor.fetchone()
    return tuple(row) if row is not None else None


def parse_config_json(text: str) -> dict:
    """Parse JSON config safely (the fix for pickle.loads on raw bytes).

    JSON can only express plain data, so parsing it cannot execute code.
    Size and top-level type are validated before the value is trusted.
    """
    if not isinstance(text, str):
        raise TypeError("config must be a string")
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ValueError("config is too large")
    parsed = json.loads(text)  # raises json.JSONDecodeError on bad input
    if not isinstance(parsed, dict):
        raise ValueError("config top level must be a JSON object")
    return parsed


def hash_password(password: str, salt: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random salt.

    Returns ``(salt, digest)``. A real system would normally use a
    dedicated password-hashing library (argon2/bcrypt); this stdlib
    version keeps the demo dependency-free while showing the shape:
    per-password salt, many iterations, never store the plaintext.
    """
    if not password:
        raise ValueError("password must be non-empty")
    actual_salt = os.urandom(16) if salt is None else salt
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), actual_salt, _PBKDF2_ITERATIONS
    )
    return actual_salt, digest


def verify_password(password: str, salt: bytes, expected_digest: bytes) -> bool:
    """Constant-time password verification against a stored digest."""
    _, digest = hash_password(password, salt=salt)
    return hmac.compare_digest(digest, expected_digest)


def safe_join(base: Path, filename: str) -> Path:
    """Join ``filename`` under ``base``, rejecting path traversal.

    Absolute paths and ``..`` escapes raise ValueError instead of
    silently resolving outside the intended directory.
    """
    if not filename or Path(filename).is_absolute():
        raise ValueError("filename must be a non-empty relative path")
    base_resolved = Path(base).resolve()
    candidate = (base_resolved / filename).resolve()
    if candidate != base_resolved and base_resolved not in candidate.parents:
        raise ValueError("path escapes the base directory")
    return candidate
