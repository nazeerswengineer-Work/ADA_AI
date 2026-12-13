import tempfile
import unittest

from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from src.database import (
    initialize_database,
    get_database_connection,
)

from src.auth_manager import provision_employee_account
from src.login_service import login_employee
from src.session_manager import validate_session


TEST_PASSWORD = "SecureDevelopmentPass2026!"


class TestLoginService(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_login.db"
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
                    VALUES (?, ?, 1)
                    """,
                    ("ADA001", "Test Employee"),
                )

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

    def test_first_login_requires_password_change(self):

        result = login_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertFalse(result["success"])

        self.assertEqual(
            result["reason"],
            "PASSWORD_CHANGE_REQUIRED",
        )

        self.assertNotIn(
            "session_token",
            result,
        )

    def test_wrong_password_rejected(self):

        result = login_employee(
            "ADA001",
            "IncorrectPassword2026!",
        )

        self.assertFalse(result["success"])

        self.assertNotIn(
            "session_token",
            result,
        )

    def test_unknown_employee_rejected(self):

        result = login_employee(
            "UNKNOWN001",
            TEST_PASSWORD,
        )

        self.assertFalse(result["success"])

    def test_successful_login_creates_session(self):

        # Simulate completed first-login password change.
        with closing(get_database_connection()) as conn:
            with conn:

                conn.execute(
                    """
                    UPDATE user_credentials
                    SET must_change_password = 0
                    WHERE employee_id = ?
                    """,
                    ("ADA001",),
                )

        result = login_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertTrue(result["success"])

        session = validate_session(
            result["session_token"]
        )

        self.assertIsNotNone(session)

        self.assertEqual(
            session["employee_id"],
            "ADA001",
        )


if __name__ == "__main__":
    unittest.main()