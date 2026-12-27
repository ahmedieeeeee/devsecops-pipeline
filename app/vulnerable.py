"""DO NOT USE - intentionally vulnerable teaching examples.

This module exists only to show, side by side with app/secure.py, what the
pipeline's scanners are meant to catch. It is:

- never imported by the secure app (a test enforces this),
- never copied into the Docker image,
- excluded from the SAST scan targets in CI (the shipped code is gated),
- allowlisted in .gitleaks.toml by exact path + placeholder literal.

Every function below is a textbook anti-pattern. Do not copy them into
real code. See docs/vuln-to-fix.md for the fixed version of each one.
"""

import pickle
import sqlite3
import subprocess

# DO NOT USE: hardcoded secret. The value is a placeholder, not a real
# credential - but in real code this pattern leaks via git history forever.
HARDCODED_SECRET_PLACEHOLDER = "PLACEHOLDER_DO_NOT_USE_NOT_A_REAL_SECRET"  # gitleaks:allow - labelled teaching placeholder, not a real secret


def find_user_vulnerable(conn: sqlite3.Connection, username: str):
    """DO NOT USE: SQL injection via f-string interpolation.

    A username like  ' OR '1'='1  turns the WHERE clause into a tautology
    and returns rows the caller never asked for.
    """
    query = f"SELECT id, username, email FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchone()


def load_session_vulnerable(raw: bytes):
    """DO NOT USE: unsafe deserialization.

    pickle.loads on attacker-controlled bytes executes arbitrary code
    embedded in the payload during unpickling.
    """
    return pickle.loads(raw)


def ping_host_vulnerable(host: str) -> str:
    """DO NOT USE: command injection via shell=True string interpolation."""
    return subprocess.check_output(
        f"ping -c 1 {host}", shell=True, text=True, timeout=5
    )
