from __future__ import annotations

import hashlib
import re
import secrets
import sqlite3
import time
from enum import Enum

from pydantic import BaseModel

from app.core.config import settings
from app.core.db import Database, database
from app.core.passwords import hash_password, validate_password_policy, verify_password

USERNAME_PATTERN = r"^[a-z0-9][a-z0-9._-]{2,63}$"
SESSION_TOUCH_INTERVAL_SECONDS = 60


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


ROLE_RANK = {Role.VIEWER: 1, Role.ANALYST: 2, Role.ADMIN: 3}


class UserRecord(BaseModel):
    username: str
    role: Role
    disabled: bool
    must_change_password: bool
    created_at: float


class AccountError(Exception):
    pass


class UserExistsError(AccountError):
    pass


class UserNotFoundError(AccountError):
    pass


class LastAdminError(AccountError):
    pass


class UserLimitError(AccountError):
    pass


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _record(row: sqlite3.Row) -> UserRecord:
    return UserRecord(
        username=row["username"],
        role=Role(row["role"]),
        disabled=bool(row["disabled"]),
        must_change_password=bool(row["must_change_password"]),
        created_at=row["created_at"],
    )


def _other_active_admins(conn: sqlite3.Connection, username: str) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM users WHERE role = ? AND disabled = 0 AND username != ?",
        (Role.ADMIN.value, username),
    ).fetchone()[0]


class AccountService:
    def __init__(self, db: Database) -> None:
        self._db = db
        self._dummy_hash: str | None = None

    # --- users ---

    def count_users(self) -> int:
        return self._db.query("SELECT COUNT(*) FROM users")[0][0]

    def list_users(self) -> list[UserRecord]:
        return [_record(row) for row in self._db.query("SELECT * FROM users ORDER BY username")]

    def get_user(self, username: str) -> UserRecord | None:
        rows = self._db.query("SELECT * FROM users WHERE username = ?", (username,))
        return _record(rows[0]) if rows else None

    def create_user(self, username: str, password: str, role: Role, must_change_password: bool = True) -> UserRecord:
        if not re.match(USERNAME_PATTERN, username):
            raise ValueError("Username must have 3-64 characters: lowercase letters, digits, '.', '_' or '-'")
        validate_password_policy(password, username)
        password_hash = hash_password(password)
        with self._db.transaction() as conn:
            if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= settings.max_users:
                raise UserLimitError(f"User limit reached ({settings.max_users})")
            try:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, disabled, must_change_password, created_at)"
                    " VALUES (?, ?, ?, 0, ?, ?)",
                    (username, password_hash, role.value, int(must_change_password), time.time()),
                )
            except sqlite3.IntegrityError as exc:
                raise UserExistsError(username) from exc
        user = self.get_user(username)
        assert user is not None
        return user

    def authenticate(self, username: str, password: str) -> UserRecord | None:
        rows = self._db.query("SELECT * FROM users WHERE username = ?", (username,))
        if not rows:
            # Spend the same hashing time so latency does not reveal which usernames exist.
            if self._dummy_hash is None:
                self._dummy_hash = hash_password(secrets.token_urlsafe(16))
            verify_password(password, self._dummy_hash)
            return None
        row = rows[0]
        if not verify_password(password, row["password_hash"]) or row["disabled"]:
            return None
        return _record(row)

    def set_password(
        self, username: str, new_password: str, must_change_password: bool, keep_session: str | None = None
    ) -> None:
        validate_password_policy(new_password, username)
        password_hash = hash_password(new_password)
        with self._db.transaction() as conn:
            updated = conn.execute(
                "UPDATE users SET password_hash = ?, must_change_password = ? WHERE username = ?",
                (password_hash, int(must_change_password), username),
            ).rowcount
            if not updated:
                raise UserNotFoundError(username)
            # A password change must evict whoever else holds a session for this account.
            conn.execute(
                "DELETE FROM sessions WHERE username = ? AND token_hash != ?", (username, keep_session or "")
            )

    def update_user(self, username: str, role: Role | None = None, disabled: bool | None = None) -> UserRecord:
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if row is None:
                raise UserNotFoundError(username)
            new_role = role.value if role is not None else row["role"]
            new_disabled = int(disabled) if disabled is not None else row["disabled"]
            is_active_admin = row["role"] == Role.ADMIN.value and not row["disabled"]
            if is_active_admin and (new_role != Role.ADMIN.value or new_disabled):
                if _other_active_admins(conn, username) == 0:
                    raise LastAdminError("At least one active administrator is required")
            conn.execute(
                "UPDATE users SET role = ?, disabled = ? WHERE username = ?", (new_role, new_disabled, username)
            )
            if new_disabled:
                conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        user = self.get_user(username)
        assert user is not None
        return user

    def delete_user(self, username: str) -> None:
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if row is None:
                raise UserNotFoundError(username)
            if row["role"] == Role.ADMIN.value and not row["disabled"] and _other_active_admins(conn, username) == 0:
                raise LastAdminError("At least one active administrator is required")
            conn.execute("DELETE FROM users WHERE username = ?", (username,))

    def ensure_bootstrap_admin(self) -> str | None:
        """Create the first administrator; returns the password only when it had to be generated."""
        if self.count_users() > 0:
            return None
        generated = None
        password = settings.bootstrap_admin_password
        if password is None:
            generated = password = secrets.token_urlsafe(18)
        self.create_user(settings.bootstrap_admin_username, password, Role.ADMIN, must_change_password=True)
        return generated

    # --- sessions ---

    def create_session(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._db.transaction() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE created_at < ? OR last_seen < ?",
                (now - settings.session_absolute_hours * 3600, now - settings.session_idle_minutes * 60),
            )
            # Only the hash is stored: a leaked database cannot be replayed as live sessions.
            conn.execute(
                "INSERT INTO sessions (token_hash, username, created_at, last_seen) VALUES (?, ?, ?, ?)",
                (hash_token(token), username, now, now),
            )
        return token

    def resolve_session(self, token: str) -> tuple[UserRecord, str] | None:
        token_hash = hash_token(token)
        rows = self._db.query(
            "SELECT s.created_at AS session_created, s.last_seen, u.username, u.role, u.disabled,"
            " u.must_change_password, u.created_at"
            " FROM sessions s JOIN users u ON u.username = s.username WHERE s.token_hash = ?",
            (token_hash,),
        )
        if not rows:
            return None
        row = rows[0]
        now = time.time()
        expired = (
            now - row["session_created"] > settings.session_absolute_hours * 3600
            or now - row["last_seen"] > settings.session_idle_minutes * 60
        )
        if expired or row["disabled"]:
            self.revoke_session(token_hash)
            return None
        if now - row["last_seen"] > SESSION_TOUCH_INTERVAL_SECONDS:
            self._db.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, token_hash))
        return _record(row), token_hash

    def revoke_session(self, token_hash: str) -> None:
        self._db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def revoke_user_sessions(self, username: str) -> None:
        self._db.execute("DELETE FROM sessions WHERE username = ?", (username,))


accounts = AccountService(database)
