import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from contextlib import closing

from src.database import (
    initialize_database,
    get_database_connection,
)

from src.auth_manager import (
    provision_employee_account,
    authenticate_employee,
)

from src.admin_manager import (
    generate_temporary_password,
    is_admin,
    reset_employee_password,
    unlock_employee_account,
)
from src.session_manager import create_session


TEST_PASSWORD = "SecureDevelopmentPass2026!"


class TestAdminManager(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_admin.db"
        )

        self.db_patcher = patch(
            "src.database.DATABASE_PATH",
            self.db_path,
        )

        self.db_patcher.start()
        self.addCleanup(self.db_patcher.stop)

        initialize_database()

        with closing(get_database_connection()) as conn:
            with conn:

                conn.execute(
                    """
                    INSERT INTO employees (
                        employee_id,
                        employee_name,
                        is_active
                    )
                    VALUES (?, ?, ?)
                    """,
                    ("ADMIN001", "Test Administrator", 1),
                )

                conn.execute(
                    """
                    INSERT INTO employees (
                        employee_id,
                        employee_name,
                        is_active
                    )
                    VALUES (?, ?, ?)
                    """,
                    ("ADA001", "Test Employee", 1),
                )

                conn.execute(
                    """
                    INSERT INTO employees (
                        employee_id,
                        employee_name,
                        is_active
                    )
                    VALUES (?, ?, ?)
                    """,
                    ("ADA002", "Inactive Employee", 0),
                )

        provision_employee_account(
            "ADMIN001",
            TEST_PASSWORD,
        )

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        # Test-only administrator role assignment.
        with closing(get_database_connection()) as conn:
            with conn:

                conn.execute(
                    """
                    INSERT INTO user_roles (
                        employee_id,
                        role
                    )
                    VALUES (?, 'ADMIN')
                    """,
                    ("ADMIN001",),
                )
        with closing(get_database_connection()) as conn:
            with conn:
                conn.execute(
                    """
                    UPDATE user_credentials
                    SET must_change_password = 0
                    WHERE employee_id IN (?, ?)
                    """,
                    ("ADMIN001", "ADA001"),
                )

        self.admin_token = create_session("ADMIN001")
        self.employee_token = create_session("ADA001")

    def test_temporary_password_generation(self):

        password = generate_temporary_password()

        self.assertEqual(len(password), 20)

    def test_admin_role_recognized(self):

        self.assertTrue(
            is_admin("ADMIN001")
        )

    def test_employee_not_admin(self):

        self.assertFalse(
            is_admin("ADA001")
        )

    def test_unauthorized_reset_rejected(self):

        with self.assertRaises(PermissionError):

            reset_employee_password(
                self.employee_token,
                "ADA001",
            )

    def test_admin_password_reset(self):

        result = reset_employee_password(
            self.admin_token,
            "ADA001",
        )

        self.assertTrue(result["success"])

        login = authenticate_employee(
            "ADA001",
            result["temporary_password"],
        )

        self.assertTrue(login["authenticated"])

        self.assertTrue(
            login["must_change_password"]
        )

    def test_old_password_invalid_after_reset(self):

        reset_employee_password(
            self.admin_token,
            "ADA001",
        )

        login = authenticate_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertFalse(
            login["authenticated"]
        )

    def test_unknown_employee_reset_rejected(self):

        with self.assertRaises(ValueError):

            reset_employee_password(
                self.admin_token,
                "UNKNOWN001",
            )

    def test_account_unlock(self):

        with closing(get_database_connection()) as conn:
            with conn:

                conn.execute(
                    """
                    UPDATE user_credentials
                    SET
                        failed_login_attempts = 5,
                        locked_until = ?
                    WHERE employee_id = ?
                    """,
                    (
                        "2099-01-01T00:00:00+00:00",
                        "ADA001",
                    ),
                )

        result = unlock_employee_account(
                    self.admin_token,
                    "ADA001",
                )

        self.assertTrue(result["success"])

        login = authenticate_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertTrue(login["authenticated"])

    def test_reset_audit_event(self):

        reset_employee_password(
            self.admin_token,
            "ADA001",
        )

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT COUNT(*) AS total
                FROM authentication_audit
                WHERE event_type = ?
                """,
                ("PASSWORD_RESET_BY_ADMIN",),
            ).fetchone()

            self.assertEqual(
                row["total"],
                1,
            )


if __name__ == "__main__":
    unittest.main()