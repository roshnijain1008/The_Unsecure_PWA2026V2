from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import bcrypt

# Keep the default database beside this project; DATABASE_PATH can override it.
DB_PATH = Path(os.environ.get("DATABASE_PATH", Path(__file__).resolve().parent / "database_files" / "database.db"))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)


class DuplicateUserError(Exception):
    """Raised when a username is already registered."""


def _connect():
    # Use a bounded wait for locks, row mappings, and database-enforced relations.
    con = sqlite3.connect(str(DB_PATH), timeout=5)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 5000")
    return con


def _hash_password(password: str) -> str:
    # bcrypt stores a salted, intentionally expensive hash instead of the password.
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def insertUser(username, password, DoB):
    # Hash before storage and bind all user-provided values as SQL parameters.
    password_hash = _hash_password(password)
    try:
        with _connect() as con:
            con.execute(
                "INSERT INTO users (username, password, dateOfBirth) VALUES (?, ?, ?)",
                (username, password_hash, DoB),
            )
    except sqlite3.IntegrityError as exc:
        raise DuplicateUserError from exc


def retrieveUsers(username, password):
    # Look up by username with a bound parameter; never build SQL from user input.
    with _connect() as con:
        row = con.execute(
            "SELECT password FROM users WHERE username = ? LIMIT 1", (username,)
        ).fetchone()
    if row is None:
        return False
    try:
        # Compare against bcrypt hash. Plaintext legacy records are rejected below.
        return bcrypt.checkpw(password.encode("utf-8"), row["password"].encode("ascii"))
    except (ValueError, TypeError, AttributeError):
        # Legacy plaintext or malformed credentials are rejected; reset those accounts.
        return False


def insertFeedback(feedback):
    # Parameter binding prevents feedback text from becoming executable SQL.
    with _connect() as con:
        con.execute("INSERT INTO feedback (feedback) VALUES (?)", (feedback,))


def listFeedback():
    # Return a bounded, newest-first result set. Templates should autoescape text.
    with _connect() as con:
        return con.execute("SELECT * FROM feedback ORDER BY rowid DESC LIMIT 100").fetchall()
