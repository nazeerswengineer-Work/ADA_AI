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


TEST_PASSWORD = "SecureDevelopmentPass2026!"


class TestAuthManager(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_auth.db"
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

    def test_account_provisioning(self):

        result = provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertTrue(result)

    def test_correct_login(self):

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        result = authenticate_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertTrue(
            result["authenticated"]
        )

    def test_wrong_password(self):

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        result = authenticate_employee(
            "ADA001",
            "WrongPassword2026!",
        )

        self.assertFalse(
            result["authenticated"]
        )

    def test_unknown_employee(self):

        result = authenticate_employee(
            "UNKNOWN001",
            TEST_PASSWORD,
        )

        self.assertFalse(
            result["authenticated"]
        )

    def test_inactive_employee_rejected(self):

        with self.assertRaises(ValueError):
            provision_employee_account(
                "ADA002",
                TEST_PASSWORD,
            )

    def test_duplicate_provisioning_rejected(self):

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        with self.assertRaises(ValueError):
            provision_employee_account(
                "ADA001",
                TEST_PASSWORD,
            )

    def test_first_login_requires_password_change(self):

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        result = authenticate_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertTrue(
            result["must_change_password"]
        )

    def test_account_lockout(self):

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        for _ in range(5):
            authenticate_employee(
                "ADA001",
                "WrongPassword2026!",
            )

        result = authenticate_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertFalse(
            result["authenticated"]
        )

        self.assertEqual(
            result["reason"],
            "ACCOUNT_LOCKED",
        )

    def test_authentication_audit(self):

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        authenticate_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT COUNT(*) AS total
                FROM authentication_audit
                WHERE event_type = 'LOGIN_SUCCESS'
                """
            ).fetchone()

            self.assertEqual(
                row["total"],
                1,
            )


if __name__ == "__main__":
    unittest.main()