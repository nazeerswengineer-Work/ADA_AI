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
    change_employee_password,
)

from src.admin_manager import reset_employee_password

from src.session_manager import (
    create_session,
    validate_session,
    hash_session_token,
)
from src.session_manager import create_session


OLD_PASSWORD = "TemporarySecurePass2026!"
NEW_PASSWORD = "NewSecurePassphrase2026!"


class TestSessionSecurity(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_security.db"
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

                conn.execute(
                    """
                    INSERT INTO employees (
                        employee_id,
                        employee_name,
                        is_active
                    )
                    VALUES (?, ?, 1)
                    """,
                    ("ADMIN001", "Test Administrator"),
                )

        provision_employee_account(
            "ADA001",
            OLD_PASSWORD,
        )

        provision_employee_account(
            "ADMIN001",
            OLD_PASSWORD,
        )

        # Test-only administrator role.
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

                # Simulate completed first-login password change.
                conn.execute(
                    """
                    UPDATE user_credentials
                    SET must_change_password = 0
                    WHERE employee_id IN (?, ?)
                    """,
                    ("ADA001", "ADMIN001"),
                )

    def test_malformed_token_rejected(self):

        self.assertIsNone(
            validate_session("invalid-token")
        )

    def test_idle_expiration(self):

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

    def test_absolute_expiration(self):

        token = create_session("ADA001")

        with closing(get_database_connection()) as conn:
            with conn:

                conn.execute(
                    """
                    UPDATE user_sessions
                    SET absolute_expires_at = ?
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

    def test_future_creation_timestamp_rejected(self):

        token = create_session("ADA001")

        with closing(get_database_connection()) as conn:
            with conn:

                conn.execute(
                    """
                    UPDATE user_sessions
                    SET created_at = ?
                    WHERE token_hash = ?
                    """,
                    (
                        "2099-01-01T00:00:00+00:00",
                        hash_session_token(token),
                    ),
                )

        self.assertIsNone(
            validate_session(token)
        )

    def test_password_change_revokes_session(self):

        token = create_session("ADA001")

        result = change_employee_password(
            "ADA001",
            OLD_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        self.assertTrue(result["success"])

        self.assertIsNone(
            validate_session(token)
        )

    def test_admin_reset_revokes_session(self):

        token = create_session("ADA001")

        admin_token = create_session("ADMIN001")

        result = reset_employee_password(
            admin_token,
            "ADA001",
        )

        self.assertTrue(result["success"])

        self.assertIsNone(
            validate_session(token)
        )


if __name__ == "__main__":
    unittest.main()