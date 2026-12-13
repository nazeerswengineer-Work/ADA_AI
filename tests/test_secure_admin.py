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

from src.session_manager import (
    create_session,
    revoke_session,
)

from src.admin_manager import (
    reset_employee_password,
    unlock_employee_account,
)


TEST_PASSWORD = "SecureDevelopmentPass2026!"


class TestSecureAdmin(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_secure_admin.db"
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

                for employee_id in (
                    "ADMIN001",
                    "ADA001",
                ):
                    conn.execute(
                        """
                        INSERT INTO employees (
                            employee_id,
                            employee_name,
                            is_active
                        )
                        VALUES (?, ?, 1)
                        """,
                        (employee_id, employee_id),
                    )

        for employee_id in ("ADMIN001", "ADA001"):
            provision_employee_account(
                employee_id,
                TEST_PASSWORD,
            )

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

    def test_admin_reset_allowed(self):

        result = reset_employee_password(
            self.admin_token,
            "ADA001",
        )

        self.assertTrue(result["success"])

    def test_employee_reset_denied(self):

        with self.assertRaises(PermissionError):
            reset_employee_password(
                self.employee_token,
                "ADA001",
            )

    def test_forged_admin_id_denied(self):

        with self.assertRaises(PermissionError):
            reset_employee_password(
                "ADMIN001",
                "ADA001",
            )

    def test_revoked_admin_session_denied(self):

        revoke_session(self.admin_token)

        with self.assertRaises(PermissionError):
            reset_employee_password(
                self.admin_token,
                "ADA001",
            )

    def test_admin_role_revocation_denied(self):

        with closing(get_database_connection()) as conn:
            with conn:

                conn.execute(
                    """
                    DELETE FROM user_roles
                    WHERE employee_id = ?
                      AND role = 'ADMIN'
                    """,
                    ("ADMIN001",),
                )

        with self.assertRaises(PermissionError):
            reset_employee_password(
                self.admin_token,
                "ADA001",
            )

    def test_employee_unlock_denied(self):

        with self.assertRaises(PermissionError):
            unlock_employee_account(
                self.employee_token,
                "ADA001",
            )

    def test_admin_unlock_allowed(self):

        result = unlock_employee_account(
            self.admin_token,
            "ADA001",
        )

        self.assertTrue(result["success"])


if __name__ == "__main__":
    unittest.main()