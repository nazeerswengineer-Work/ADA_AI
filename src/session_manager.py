import hashlib
import secrets
from contextlib import closing
from datetime import datetime, timedelta, timezone

from src.database import get_database_connection


SESSION_IDLE_MINUTES = 30
SESSION_ABSOLUTE_HOURS = 8


def utc_now():
    return datetime.now(timezone.utc)


def timestamp(value):
    return value.isoformat()


def hash_session_token(token):
    if not isinstance(token, str) or not token:
        raise ValueError("Invalid session token.")

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_session(employee_id):
    """
    Create a session for an employee whose credentials
    have already been verified by the trusted backend.

    Do not expose this function directly to user input.
    """

    if not isinstance(employee_id, str):
        raise ValueError("Invalid employee ID.")

    employee_id = employee_id.strip()

    now = utc_now()

    expires_at = now + timedelta(
        minutes=SESSION_IDLE_MINUTES
    )

    absolute_expires_at = now + timedelta(
        hours=SESSION_ABSOLUTE_HOURS
    )

    token = secrets.token_hex(32)
    token_hash = hash_session_token(token)

    with closing(get_database_connection()) as conn:

        conn.execute("BEGIN IMMEDIATE")

        try:
            employee = conn.execute(
                """
                SELECT
                    e.employee_id,
                    e.is_active,
                    c.must_change_password,
                    c.locked_until
                FROM employees e
                JOIN user_credentials c
                    ON e.employee_id = c.employee_id
                WHERE e.employee_id = ?
                """,
                (employee_id,),
            ).fetchone()

            if employee is None:
                raise PermissionError(
                    "Session creation denied."
                )

            if employee["is_active"] != 1:
                raise PermissionError(
                    "Session creation denied."
                )

            if employee["must_change_password"] != 0:
                raise PermissionError(
                    "Password change required."
                )

            if employee["locked_until"]:
                lock_time = datetime.fromisoformat(
                    employee["locked_until"]
                )

                if now < lock_time:
                    raise PermissionError(
                        "Account is locked."
                    )

            conn.execute(
                """
                INSERT INTO user_sessions (
                    employee_id,
                    token_hash,
                    created_at,
                    last_activity_at,
                    expires_at,
                    absolute_expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    employee_id,
                    token_hash,
                    timestamp(now),
                    timestamp(now),
                    timestamp(expires_at),
                    timestamp(absolute_expires_at),
                ),
            )

            conn.commit()

        except Exception:
            conn.rollback()
            raise

    return token


def validate_session(token):
    """
    Validate a server-side session.

    Returns employee identity information when valid.
    Returns None when invalid, expired, or revoked.
    """

    if not isinstance(token, str):
        return None

    if len(token) != 64:
        return None

    try:
        bytes.fromhex(token)
    except ValueError:
        return None

    token_hash = hash_session_token(token)
    now = utc_now()

    with closing(get_database_connection()) as conn:

        conn.execute("BEGIN IMMEDIATE")

        try:
            session = conn.execute(
                """
                SELECT
                    s.session_id,
                    s.employee_id,
                    s.created_at,
                    s.expires_at,
                    s.absolute_expires_at,
                    s.revoked_at,
                    e.employee_name,
                    e.is_active,
                    c.must_change_password,
                    c.locked_until
                FROM user_sessions s
                JOIN employees e
                    ON s.employee_id = e.employee_id
                JOIN user_credentials c
                    ON s.employee_id = c.employee_id
                WHERE s.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()

            if session is None:
                conn.rollback()
                return None

            if session["revoked_at"] is not None:
                conn.rollback()
                return None
            created_at = datetime.fromisoformat(
                session["created_at"]
            )

            if created_at > now:
                conn.rollback()
                return None
            
            expires_at = datetime.fromisoformat(
                session["expires_at"]
            )

            absolute_expires_at = datetime.fromisoformat(
                session["absolute_expires_at"]
            )
            if absolute_expires_at <= created_at:
                conn.rollback()
                return None

            if (
                now >= expires_at
                or now >= absolute_expires_at
            ):
                conn.execute(
                    """
                    UPDATE user_sessions
                    SET revoked_at = ?
                    WHERE session_id = ?
                    """,
                    (
                        timestamp(now),
                        session["session_id"],
                    ),
                )

                conn.commit()
                return None

            if session["is_active"] != 1:
                conn.rollback()
                return None

            if session["must_change_password"] != 0:
                conn.rollback()
                return None

            if session["locked_until"]:
                lock_time = datetime.fromisoformat(
                    session["locked_until"]
                )

                if now < lock_time:
                    conn.rollback()
                    return None

            new_expires_at = min(
                now + timedelta(
                    minutes=SESSION_IDLE_MINUTES
                ),
                absolute_expires_at,
            )

            conn.execute(
                """
                UPDATE user_sessions
                SET
                    last_activity_at = ?,
                    expires_at = ?
                WHERE session_id = ?
                """,
                (
                    timestamp(now),
                    timestamp(new_expires_at),
                    session["session_id"],
                ),
            )

            conn.commit()

            return {
                "employee_id": session["employee_id"],
                "employee_name": session["employee_name"],
                "authenticated": True,
            }

        except Exception:
            conn.rollback()
            raise


def revoke_session(token):
    """
    Revoke a session during logout.
    """

    if not isinstance(token, str) or not token:
        return False

    token_hash = hash_session_token(token)

    with closing(get_database_connection()) as conn:

        with conn:
            cursor = conn.execute(
                """
                UPDATE user_sessions
                SET revoked_at = ?
                WHERE token_hash = ?
                  AND revoked_at IS NULL
                """,
                (
                    timestamp(utc_now()),
                    token_hash,
                ),
            )

            return cursor.rowcount > 0


def revoke_employee_sessions(employee_id):
    """
    Revoke all active sessions belonging to an employee.

    Intended for trusted password-change,
    password-reset, and account-administration flows.
    """

    if not isinstance(employee_id, str):
        raise ValueError("Invalid employee ID.")

    employee_id = employee_id.strip()

    with closing(get_database_connection()) as conn:

        with conn:
            cursor = conn.execute(
                """
                UPDATE user_sessions
                SET revoked_at = ?
                WHERE employee_id = ?
                  AND revoked_at IS NULL
                """,
                (
                    timestamp(utc_now()),
                    employee_id,
                ),
            )

            return cursor.rowcount