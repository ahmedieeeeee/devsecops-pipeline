"""Entrypoint for the secure demo app (what the Dockerfile runs)."""

from __future__ import annotations

import os

from app.secure import create_demo_db, find_user


def main() -> int:
    conn = create_demo_db()
    try:
        user = find_user(conn, "alice")
        print(f"demo lookup: {user[1]} <{user[2]}>" if user else "demo lookup: no user")
        # Report only whether a secret is configured - never its value.
        configured = bool(os.environ.get("APP_SECRET", "").strip())
        print(f"APP_SECRET configured: {'yes' if configured else 'no (demo mode)'}")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
