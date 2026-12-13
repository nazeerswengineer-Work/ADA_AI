import logging
import secrets
import sqlite3

from contextlib import closing
from datetime import datetime, timedelta, timezone

from src.database import get_database_connection
from src.password_manager import (
    hash_password,
    verify_password,
    validate_password,
    passwords_match,
)



LOGGER = logging.getLogger(__name__)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
PASSWORD_HISTORY_LIMIT = 5


def utc_now():
    return datetime.now(timezone.utc)


def utc_timestamp():
    return utc_now().isoformat()


def record_auth_event(
    conn,
    employee_id,
    event_type,
    details=None,
):
    conn.execute(
        """
        INSERT INTO authentication_audit (
            employee_id,
            event_type,
            details
        )
        VALUES (?, ?, ?)
        """,
        (employee_id, event_type, details),
    )


def provision_employee_account(
    employee_id,
    temporary_password,
):
    """
    Create credentials for an existing active employee.

    The temporary password must be supplied through
    a controlled provisioning process.
    """

    employee_id = employee_id.strip()

    password_hash = hash_password(temporary_password)

    with closing(get_database_connection()) as conn:
        with conn:

            employee = conn.execute(
                """
                SELECT employee_id, is_active
                FROM employees
                WHERE employee_id = ?
                """,
                (employee_id,),
            ).fetchone()

            if employee is None:
                raise ValueError(
                    "Employee does not exist."
                )

            if employee["is_active"] != 1:
                raise ValueError(
                    "Inactive employees cannot be provisioned."
                )

            existing = conn.execute(
                """
                SELECT employee_id
                FROM user_credentials
                WHERE employee_id = ?
                """,
                (employee_id,),
            ).fetchone()

            if existing is not None:
                raise ValueError(
                    "Employee account already exists."
                )

            conn.execute(
                """
                INSERT INTO user_credentials (
                    employee_id,
                    password_hash,
                    must_change_password
                )
                VALUES (?, ?, 1)
                """,
                (employee_id, password_hash),
            )

            conn.execute(
                """
                INSERT INTO user_roles (
                    employee_id,
                    role
                )
                VALUES (?, 'EMPLOYEE')
                """,
                (employee_id,),
            )

            record_auth_event(
                conn,
                employee_id,
                "ACCOUNT_PROVISIONED",
            )

    LOGGER.info(
        "Employee account provisioned: %s",
        employee_id,
    )

    return True


def authenticate_employee(
    employee_id,
    password,
):
    """
    Authenticate an employee using employee ID
    and password.

    Returns an authentication result dictionary.
    """

    if not isinstance(employee_id, str):
        return {
            "authenticated": False,
            "reason": "INVALID_CREDENTIALS",
        }

    if not isinstance(password, str):
        return {
            "authenticated": False,
            "reason": "INVALID_CREDENTIALS",
        }

    employee_id = employee_id.strip()

    with closing(get_database_connection()) as conn:

        employee = conn.execute(
            """
            SELECT
                e.employee_id,
                e.employee_name,
                e.is_active,
                c.password_hash,
                c.must_change_password,
                c.failed_login_attempts,
                c.locked_until
            FROM employees e
            JOIN user_credentials c
                ON e.employee_id = c.employee_id
            WHERE e.employee_id = ?
            """,
            (employee_id,),
        ).fetchone()

        if employee is None:
            return {
                "authenticated": False,
                "reason": "INVALID_CREDENTIALS",
            }

        if employee["is_active"] != 1:
            return {
                "authenticated": False,
                "reason": "INVALID_CREDENTIALS",
            }

        now = utc_now()

        locked_until = employee["locked_until"]

        if locked_until:

            lock_time = datetime.fromisoformat(
                locked_until
            )

            if now < lock_time:
                return {
                    "authenticated": False,
                    "reason": "ACCOUNT_LOCKED",
                }

        password_valid = verify_password(
            password,
            employee["password_hash"],
        )

        if not password_valid:

            failed_attempts = (
                employee["failed_login_attempts"] + 1
            )

            new_lock = None

            if failed_attempts >= MAX_FAILED_ATTEMPTS:
                new_lock = (
                    now + timedelta(
                        minutes=LOCKOUT_MINUTES
                    )
                ).isoformat()

            with conn:

                conn.execute(
                    """
                    UPDATE user_credentials
                    SET
                        failed_login_attempts = ?,
                        locked_until = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE employee_id = ?
                    """,
                    (
                        failed_attempts,
                        new_lock,
                        employee_id,
                    ),
                )

                record_auth_event(
                    conn,
                    employee_id,
                    "LOGIN_FAILED",
                )

            return {
                "authenticated": False,
                "reason": (
                    "ACCOUNT_LOCKED"
                    if new_lock
                    else "INVALID_CREDENTIALS"
                ),
            }

        with conn:

            conn.execute(
                """
                UPDATE user_credentials
                SET
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE employee_id = ?
                """,
                (employee_id,),
            )

            record_auth_event(
                conn,
                employee_id,
                "LOGIN_SUCCESS",
            )

        return {
            "authenticated": True,
            "employee_id": employee["employee_id"],
            "employee_name": employee["employee_name"],
            "must_change_password": bool(
                employee["must_change_password"]
            ),
        }

def change_employee_password(
    employee_id: str,
    current_password: str,
    new_password: str,
    confirm_password: str,
) -> dict:

    if not isinstance(employee_id, str) or not all(
        isinstance(value, str)
        for value in (
            current_password,
            new_password,
            confirm_password,
        )
    ):
        return {
            "success": False,
            "reason": "INVALID_REQUEST",
        }

    employee_id = employee_id.strip()

    if not passwords_match(new_password, confirm_password):
        return {
            "success": False,
            "reason": "PASSWORD_CONFIRMATION_MISMATCH",
        }

    try:
        validate_password(new_password)
    except ValueError:
        return {
            "success": False,
            "reason": "PASSWORD_POLICY_VIOLATION",
        }

    with closing(get_database_connection()) as conn:

        conn.execute("BEGIN IMMEDIATE")

        try:
            employee = conn.execute(
                """
                SELECT
                    e.is_active,
                    c.password_hash,
                    c.failed_login_attempts,
                    c.locked_until
                FROM employees e
                JOIN user_credentials c
                    ON e.employee_id = c.employee_id
                WHERE e.employee_id = ?
                """,
                (employee_id,),
            ).fetchone()

            if employee is None or employee["is_active"] != 1:
                conn.rollback()
                return {
                    "success": False,
                    "reason": "INVALID_CREDENTIALS",
                }

            now = utc_now()

            if employee["locked_until"]:
                lock_time = datetime.fromisoformat(
                    employee["locked_until"]
                )

                if now < lock_time:
                    conn.rollback()
                    return {
                        "success": False,
                        "reason": "ACCOUNT_LOCKED",
                    }

            if not verify_password(
                current_password,
                employee["password_hash"],
            ):

                attempts = employee["failed_login_attempts"] + 1

                new_lock = None

                if attempts >= MAX_FAILED_ATTEMPTS:
                    new_lock = (
                        now + timedelta(minutes=LOCKOUT_MINUTES)
                    ).isoformat()

                conn.execute(
                    """
                    UPDATE user_credentials
                    SET
                        failed_login_attempts = ?,
                        locked_until = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE employee_id = ?
                    """,
                    (attempts, new_lock, employee_id),
                )

                record_auth_event(
                    conn,
                    employee_id,
                    "PASSWORD_CHANGE_FAILED",
                )

                # Revoke existing sessions after password change.
                conn.execute(
                    """
                    UPDATE user_sessions
                    SET revoked_at = ?
                    WHERE employee_id = ?
                    AND revoked_at IS NULL
                    """,
                    (
                        utc_timestamp(),
                        employee_id,
                    ),
                )

                conn.commit()

                return {
                    "success": False,
                    "reason": (
                        "ACCOUNT_LOCKED"
                        if new_lock
                        else "INVALID_CREDENTIALS"
                    ),
                }

            # Reject reuse of the current password.
            if verify_password(
                new_password,
                employee["password_hash"],
            ):
                record_auth_event(
                    conn,
                    employee_id,
                    "PASSWORD_REUSE_REJECTED",
                )
                conn.commit()

                return {
                    "success": False,
                    "reason": "PASSWORD_REUSE",
                }

            # Check previously used passwords.
            history_rows = conn.execute(
                """
                SELECT password_hash
                FROM password_history
                WHERE employee_id = ?
                ORDER BY history_id DESC
                LIMIT ?
                """,
                (employee_id, PASSWORD_HISTORY_LIMIT - 1),
            ).fetchall()

            for history in history_rows:
                if verify_password(
                    new_password,
                    history["password_hash"],
                ):
                    record_auth_event(
                        conn,
                        employee_id,
                        "PASSWORD_REUSE_REJECTED",
                    )
                    conn.commit()

                    return {
                        "success": False,
                        "reason": "PASSWORD_REUSE",
                    }

            new_hash = hash_password(new_password)

            # Save the outgoing password hash.
            conn.execute(
                """
                INSERT INTO password_history (
                    employee_id,
                    password_hash
                )
                VALUES (?, ?)
                """,
                (
                    employee_id,
                    employee["password_hash"],
                ),
            )

            # Keep only the four most recent historical
            # hashes, plus the current credential hash.
            conn.execute(
                """
                DELETE FROM password_history
                WHERE employee_id = ?
                  AND history_id NOT IN (
                      SELECT history_id
                      FROM password_history
                      WHERE employee_id = ?
                      ORDER BY history_id DESC
                      LIMIT ?
                  )
                """,
                (
                    employee_id,
                    employee_id,
                    PASSWORD_HISTORY_LIMIT - 1,
                ),
            )

            conn.execute(
                """
                UPDATE user_credentials
                SET
                    password_hash = ?,
                    must_change_password = 0,
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    password_changed_at = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE employee_id = ?
                """,
                (
                    new_hash,
                    utc_timestamp(),
                    employee_id,
                ),
            )

            record_auth_event(
                conn,
                employee_id,
                "PASSWORD_CHANGED",
            )

            # Invalidate all existing sessions after password change.
            conn.execute(
                """
                UPDATE user_sessions
                SET revoked_at = ?
                WHERE employee_id = ?
                AND revoked_at IS NULL
                """,
                (
                    utc_timestamp(),
                    employee_id,
                ),
            )

            conn.commit()

        except Exception:
            conn.rollback()
            raise

    LOGGER.info(
        "Password changed for employee: %s",
        employee_id,
    )

    return {
        "success": True,
        "reason": "PASSWORD_CHANGED",
    }