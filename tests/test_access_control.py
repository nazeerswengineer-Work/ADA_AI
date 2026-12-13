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
    revoke_session,
)

from src.access_control import (
    AuthorizationError,
    get_authenticated_context,
    has_permission,
    require_permission,
)


TEST_PASSWORD = "SecureDevelopmentPass2026!"


class TestAccessControl(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_rbac.db"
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
            TEST_PASSWORD,
        )

        provision_employee_account(
            "ADMIN001",
            TEST_PASSWORD,
        )

        # Test-only administrator assignment.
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
                    ("ADA001", "ADMIN001"),
                )

        self.employee_token = create_session(
            "ADA001"
        )

        self.admin_token = create_session(
            "ADMIN001"
        )

    def test_employee_dashboard_allowed(self):

        self.assertTrue(
            has_permission(
                self.employee_token,
                "VIEW_DASHBOARD",
            )
        )

    def test_employee_admin_access_denied(self):

        self.assertFalse(
            has_permission(
                self.employee_token,
                "VIEW_EMPLOYEE_MASTER",
            )
        )

    def test_admin_employee_master_allowed(self):

        self.assertTrue(
            has_permission(
                self.admin_token,
                "VIEW_EMPLOYEE_MASTER",
            )
        )

    def test_admin_password_reset_allowed(self):

        context = require_permission(
            self.admin_token,
            "RESET_EMPLOYEE_PASSWORD",
        )

        self.assertEqual(
            context["employee_id"],
            "ADMIN001",
        )

    def test_employee_password_reset_denied(self):

        with self.assertRaises(
            AuthorizationError
        ):

            require_permission(
                self.employee_token,
                "RESET_EMPLOYEE_PASSWORD",
            )

    def test_invalid_session_denied(self):

        with self.assertRaises(
            AuthorizationError
        ):

            require_permission(
                "invalid_token",
                "VIEW_DASHBOARD",
            )

    def test_revoked_session_denied(self):

        revoke_session(
            self.employee_token
        )

        self.assertFalse(
            has_permission(
                self.employee_token,
                "VIEW_DASHBOARD",
            )
        )

    def test_unknown_permission_denied(self):

        self.assertFalse(
            has_permission(
                self.admin_token,
                "DELETE_DATABASE",
            )
        )

    def test_authenticated_context(self):

        context = get_authenticated_context(
            self.employee_token
        )

        self.assertEqual(
            context["employee_id"],
            "ADA001",
        )

        self.assertIn(
            "EMPLOYEE",
            context["roles"],
        )

    def test_role_revocation_takes_effect(self):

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

        self.assertFalse(
            has_permission(
                self.admin_token,
                "VIEW_EMPLOYEE_MASTER",
            )
        )


if __name__ == "__main__":
    unittest.main()