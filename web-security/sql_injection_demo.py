"""SQL Injection demonstration: string interpolation vs. parameterized queries.

Uses a strictly local, in-memory SQLite database with mock records.
"""

from __future__ import annotations

import sqlite3
from typing import Any


def create_mock_db() -> sqlite3.Connection:
    """Create an in-memory database populated with harmless mock accounts."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE accounts (id INTEGER PRIMARY KEY, username TEXT UNIQUE, role TEXT)"
    )
    conn.executemany(
        "INSERT INTO accounts (username, role) VALUES (?, ?)",
        [
            ("alice", "user"),
            ("bob", "user"),
            ("admin", "administrator"),
        ],
    )
    conn.commit()
    return conn


def vulnerable_find_account(conn: sqlite3.Connection, username: str) -> list[tuple[Any, ...]]:
    """VULNERABLE anti-pattern — DO NOT USE in production code.

    Directly concatenates user input into the SQL command string.
    """
    query = f"SELECT id, username, role FROM accounts WHERE username = '{username}'"
    return conn.execute(query).fetchall()


def secure_find_account(conn: sqlite3.Connection, username: str) -> list[tuple[Any, ...]]:
    """SECURE implementation using bound query parameters.

    Database driver separates SQL syntax from untrusted data values.
    """
    query = "SELECT id, username, role FROM accounts WHERE username = ?"
    return conn.execute(query, (username,)).fetchall()


if __name__ == "__main__":
    db = create_mock_db()
    normal_input = "alice"
    injection_input = "' OR '1'='1"

    print("Normal lookup (secure):   ", secure_find_account(db, normal_input))
    print("Injection test (vuln):    ", vulnerable_find_account(db, injection_input))
    print("Injection test (secure):  ", secure_find_account(db, injection_input))
