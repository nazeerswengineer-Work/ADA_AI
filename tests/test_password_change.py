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
    change_employee_password,
)


OLD_PASSWORD = "TemporarySecurePass2026!"
NEW_PASSWORD = "NewSecurePassphrase2026!"


class TestPasswordChange(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_password.db"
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
                    (
                        "ADA001",
                        "Test Employee",
                        1,
                    ),
                )

        provision_employee_account(
            "ADA001",
            OLD_PASSWORD,
        )

    def test_first_login_requires_change(self):

        result = authenticate_employee(
            "ADA001",
            OLD_PASSWORD,
        )

        self.assertTrue(
            result["must_change_password"]
        )

    def test_successful_password_change(self):

        result = change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        self.assertTrue(result["success"])

        login = authenticate_employee(
            "ADA001",
            NEW_PASSWORD,
        )

        self.assertTrue(login["authenticated"])

        self.assertFalse(
            login["must_change_password"]
        )

    def test_old_password_rejected(self):

        change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        login = authenticate_employee(
            "ADA001",
            OLD_PASSWORD,
        )

        self.assertFalse(
            login["authenticated"]
        )

    def test_wrong_current_password(self):

        result = change_employee_password(
            "ADA001",
            "IncorrectPassword2026!",
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        self.assertFalse(result["success"])

    def test_confirmation_mismatch(self):

        result = change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            "DifferentPassword2026!",
        )

        self.assertEqual(
            result["reason"],
            "PASSWORD_CONFIRMATION_MISMATCH",
        )

    def test_short_password_rejected(self):

        result = change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            "Short123",
            "Short123",
        )

        self.assertEqual(
            result["reason"],
            "PASSWORD_POLICY_VIOLATION",
        )

    def test_password_reuse_rejected(self):

        result = change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            OLD_PASSWORD,
            OLD_PASSWORD,
        )

        self.assertEqual(
            result["reason"],
            "PASSWORD_REUSE",
        )

    def test_password_change_audited(self):

        change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT COUNT(*) AS total
                FROM authentication_audit
                WHERE employee_id = ?
                  AND event_type = ?
                """,
                (
                    "ADA001",
                    "PASSWORD_CHANGED",
                ),
            ).fetchone()

            self.assertEqual(
                row["total"],
                1,
            )

    def test_password_change_timestamp(self):

        change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT
                    must_change_password,
                    password_changed_at
                FROM user_credentials
                WHERE employee_id = ?
                """,
                ("ADA001",),
            ).fetchone()

            self.assertEqual(
                row["must_change_password"],
                0,
            )

            self.assertIsNotNone(
                row["password_changed_at"]
            )
    def test_password_history_prevents_reuse(self):

        password_two = "SecondSecurePassword2026!"
        password_three = "ThirdSecurePassword2026!"

        first = change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            password_two,
            password_two,
        )

        self.assertTrue(first["success"])

        second = change_employee_password(
            "ADA001",
            password_two,
            password_three,
            password_three,
        )

        self.assertTrue(second["success"])

        result = change_employee_password(
            "ADA001",
            password_three,
            OLD_PASSWORD,
            OLD_PASSWORD,
        )

        self.assertFalse(result["success"])

        self.assertEqual(
            result["reason"],
            "PASSWORD_REUSE",
        )


    def test_failed_password_change_increments_counter(self):

        result = change_employee_password(
            "ADA001",
            "IncorrectPassword2026!",
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        self.assertFalse(result["success"])

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT failed_login_attempts
                FROM user_credentials
                WHERE employee_id = ?
                """,
                ("ADA001",),
            ).fetchone()

            self.assertEqual(
                row["failed_login_attempts"],
                1,
            )


    def test_password_change_account_lockout(self):

        for _ in range(5):
            result = change_employee_password(
                "ADA001",
                "IncorrectPassword2026!",
                NEW_PASSWORD,
                NEW_PASSWORD,
            )

        self.assertEqual(
            result["reason"],
            "ACCOUNT_LOCKED",
        )

        result = change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        self.assertFalse(result["success"])

        self.assertEqual(
            result["reason"],
            "ACCOUNT_LOCKED",
        )


    def test_password_history_recorded(self):

        change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT COUNT(*) AS total
                FROM password_history
                WHERE employee_id = ?
                """,
                ("ADA001",),
            ).fetchone()

            self.assertEqual(
                row["total"],
                1,
            )


if __name__ == "__main__":
    unittest.main()