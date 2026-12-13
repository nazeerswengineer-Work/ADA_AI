import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from contextlib import closing

from src.database import (
    initialize_database,
    get_database_connection,
)

from src.auth_manager import provision_employee_account
from src.session_manager import (
    create_session,
    validate_session,
    revoke_session,
    revoke_employee_sessions,
    hash_session_token,
)


TEST_PASSWORD = "SecureDevelopmentPass2026!"


class TestSessionManager(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_session.db"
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

        provision_employee_account(
            "ADA001",
            TEST_PASSWORD,
        )

        # Test-only simulation of a completed
        # mandatory first-login password change.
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

    def test_create_and_validate_session(self):

        token = create_session("ADA001")

        result = validate_session(token)

        self.assertIsNotNone(result)

        self.assertEqual(
            result["employee_id"],
            "ADA001",
        )

    def test_unique_session_tokens(self):

        first = create_session("ADA001")
        second = create_session("ADA001")

        self.assertNotEqual(first, second)

    def test_plaintext_token_not_stored(self):

        token = create_session("ADA001")

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT token_hash
                FROM user_sessions
                WHERE employee_id = ?
                """,
                ("ADA001",),
            ).fetchone()

            self.assertNotEqual(
                row["token_hash"],
                token,
            )

            self.assertEqual(
                row["token_hash"],
                hash_session_token(token),
            )

    def test_invalid_token_rejected(self):

        self.assertIsNone(
            validate_session("invalid_token")
        )

    def test_logout_revokes_session(self):

        token = create_session("ADA001")

        self.assertTrue(
            revoke_session(token)
        )

        self.assertIsNone(
            validate_session(token)
        )

    def test_revoke_all_employee_sessions(self):

        first = create_session("ADA001")
        second = create_session("ADA001")

        count = revoke_employee_sessions("ADA001")

        self.assertEqual(count, 2)

        self.assertIsNone(validate_session(first))
        self.assertIsNone(validate_session(second))

    def test_inactive_employee_session_rejected(self):

        token = create_session("ADA001")

        with closing(get_database_connection()) as conn:
            with conn:
                conn.execute(
                    """
                    UPDATE employees
                    SET is_active = 0
                    WHERE employee_id = ?
                    """,
                    ("ADA001",),
                )

        self.assertIsNone(
            validate_session(token)
        )

    def test_password_change_requirement_blocks_session(self):

        with closing(get_database_connection()) as conn:
            with conn:
                conn.execute(
                    """
                    UPDATE user_credentials
                    SET must_change_password = 1
                    WHERE employee_id = ?
                    """,
                    ("ADA001",),
                )

        with self.assertRaises(PermissionError):
            create_session("ADA001")

    def test_expired_session_rejected(self):

        token = create_session("ADA001")

        with closing(get_database_connection()) as conn:
            with conn:
                conn.execute(
                    """
                    UPDATE user_sessions
                    SET expires_at = ?
                    WHERE token_hash = ?
                    """,
                    (
                        "2020-01-01T00:00:00+00:00",
                        hash_session_token(token),
                    ),
                )

        self.assertIsNone(
            validate_session(token)
        )

    def test_unknown_employee_rejected(self):

        with self.assertRaises(PermissionError):
            create_session("UNKNOWN001")


if __name__ == "__main__":
    unittest.main()