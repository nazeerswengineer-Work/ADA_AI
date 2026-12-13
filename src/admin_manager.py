import logging
import secrets
import string

from contextlib import closing

from src.database import get_database_connection
from src.password_manager import hash_password
from src.auth_manager import (
    record_auth_event,
    utc_timestamp,
)
from src.access_control import require_permission

LOGGER = logging.getLogger(__name__)

TEMP_PASSWORD_LENGTH = 20


def generate_temporary_password():
    """
    Generate a cryptographically secure temporary password.
    """

    alphabet = (
        string.ascii_letters
        + string.digits
        + "!@#$%^&*"
    )

    while True:

        password = "".join(
            secrets.choice(alphabet)
            for _ in range(TEMP_PASSWORD_LENGTH)
        )

        if (
            any(c.isupper() for c in password)
            and any(c.islower() for c in password)
            and any(c.isdigit() for c in password)
            and any(c in "!@#$%^&*" for c in password)
        ):
            return password


def is_admin(employee_id):
    """
    Check whether an active employee has an ADMIN role.

    This is an authorization lookup, not authentication.
    """

    with closing(get_database_connection()) as conn:

        row = conn.execute(
            """
            SELECT 1
            FROM employees e
            JOIN user_roles r
                ON e.employee_id = r.employee_id
            WHERE e.employee_id = ?
              AND e.is_active = 1
              AND r.role = 'ADMIN'
            """,
            (employee_id,),
        ).fetchone()

        return row is not None


def reset_employee_password(
    session_token,
    target_employee_id,
):

    """
    Reset an employee password using an authenticated
    administrator session.
    """

    context = require_permission(
        session_token,
        "RESET_EMPLOYEE_PASSWORD",
    )

    admin_id = context["employee_id"]

    if not isinstance(target_employee_id, str):
        raise ValueError("Invalid employee.")

    target_employee_id = target_employee_id.strip()

    if not target_employee_id:
        raise ValueError("Employee ID cannot be empty.")



    temporary_password = generate_temporary_password()

    password_hash = hash_password(temporary_password)

    with closing(get_database_connection()) as conn:

        conn.execute("BEGIN IMMEDIATE")

        try:

            target = conn.execute(
                """
                SELECT
                    e.employee_id,
                    e.is_active,
                    c.password_hash
                FROM employees e
                JOIN user_credentials c
                    ON e.employee_id = c.employee_id
                WHERE e.employee_id = ?
                """,
                (target_employee_id,),
            ).fetchone()

            if target is None:
                raise ValueError(
                    "Employee account does not exist."
                )

            if target["is_active"] != 1:
                raise ValueError(
                    "Inactive employee account."
                )

            conn.execute(
                """
                UPDATE user_credentials
                SET
                    password_hash = ?,
                    must_change_password = 1,
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    password_changed_at = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE employee_id = ?
                """,
                (
                    password_hash,
                    utc_timestamp(),
                    target_employee_id,
                ),
            )

            record_auth_event(
                conn,
                target_employee_id,
                "PASSWORD_RESET_BY_ADMIN",
                f"Administrator: {admin_id}",
            )

            # Revoke all existing sessions for the employee.
            conn.execute(
                """
                UPDATE user_sessions
                SET revoked_at = ?
                WHERE employee_id = ?
                AND revoked_at IS NULL
                """,
                (
                    utc_timestamp(),
                    target_employee_id,
                ),
            )

            conn.commit()

        except Exception:
            conn.rollback()
            raise

    LOGGER.info(
        "Password reset completed for employee %s",
        target_employee_id,
    )

    return {
        "success": True,
        "employee_id": target_employee_id,
        "temporary_password": temporary_password,
        "must_change_password": True,
    }


def unlock_employee_account(
    session_token,
    target_employee_id,
):
    """
    Unlock an employee account using an authenticated
    administrator session.
    """

    context = require_permission(
        session_token,
        "UNLOCK_EMPLOYEE_ACCOUNT",
    )

    admin_id = context["employee_id"]

    if not isinstance(target_employee_id, str):
        raise ValueError("Invalid employee.")

    target_employee_id = target_employee_id.strip()

    if not target_employee_id:
        raise ValueError("Employee ID cannot be empty.")

    with closing(get_database_connection()) as conn:

        conn.execute("BEGIN IMMEDIATE")

        try:

            target = conn.execute(
                """
                SELECT e.is_active
                FROM employees e
                JOIN user_credentials c
                    ON e.employee_id = c.employee_id
                WHERE e.employee_id = ?
                """,
                (target_employee_id,),
            ).fetchone()

            if target is None or target["is_active"] != 1:
                raise ValueError(
                    "Active employee account not found."
                )

            conn.execute(
                """
                UPDATE user_credentials
                SET
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE employee_id = ?
                """,
                (target_employee_id,),
            )

            record_auth_event(
                conn,
                target_employee_id,
                "ACCOUNT_UNLOCKED_BY_ADMIN",
                f"Administrator: {admin_id}",
            )

            conn.commit()

        except Exception:
            conn.rollback()
            raise

    LOGGER.info(
        "Account unlocked for employee %s",
        target_employee_id,
    )

    return {
        "success": True,
        "employee_id": target_employee_id,
    }