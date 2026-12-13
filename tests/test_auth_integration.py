import tempfile
import unittest

from pathlib import Path
from contextlib import closing
from unittest.mock import patch

from src.database import (
    initialize_database,
    get_database_connection,
)

from src.auth_manager import (
    provision_employee_account,
    change_employee_password,
)

from src.login_service import login_employee

from src.session_manager import (
    validate_session,
    revoke_session,
)

from src.access_control import (
    has_permission,
    require_permission,
    AuthorizationError,
)

from src.admin_manager import reset_employee_password


TEST_PASSWORD = "SecureDevelopmentPass2026!"
NEW_PASSWORD = "UpdatedSecurePass2026!"


class TestAuthenticationIntegration(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_integration.db"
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
                    "ADA001",
                    "ADMIN001",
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
                        (
                            employee_id,
                            employee_id,
                        ),
                    )

        for employee_id in ("ADA001", "ADMIN001"):

            provision_employee_account(
                employee_id,
                TEST_PASSWORD,
            )

        # Assign administrator role to synthetic test account.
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

                # Simulate completed first-login changes.
                conn.execute(
                    """
                    UPDATE user_credentials
                    SET must_change_password = 0
                    WHERE employee_id IN (?, ?)
                    """,
                    ("ADA001", "ADMIN001"),
                )

    def login(self, employee_id, password=TEST_PASSWORD):

        result = login_employee(
            employee_id,
            password,
        )

        self.assertTrue(
            result["success"],
            msg=f"Login failed: {result}",
        )

        return result["session_token"]

    def test_valid_employee_login(self):

        token = self.login("ADA001")

        session = validate_session(token)

        self.assertIsNotNone(session)

        self.assertEqual(
            session["employee_id"],
            "ADA001",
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

    def test_first_login_change_required(self):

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

    def test_employee_dashboard_allowed(self):

        token = self.login("ADA001")

        self.assertTrue(
            has_permission(
                token,
                "VIEW_DASHBOARD",
            )
        )

    def test_employee_admin_permission_denied(self):

        token = self.login("ADA001")

        with self.assertRaises(AuthorizationError):

            require_permission(
                token,
                "VIEW_EMPLOYEE_MASTER",
            )

    def test_admin_permission_allowed(self):

        token = self.login("ADMIN001")

        context = require_permission(
            token,
            "VIEW_EMPLOYEE_MASTER",
        )

        self.assertEqual(
            context["employee_id"],
            "ADMIN001",
        )

    def test_admin_role_revocation(self):

        token = self.login("ADMIN001")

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
                token,
                "VIEW_EMPLOYEE_MASTER",
            )
        )

    def test_logout_revokes_session(self):

        token = self.login("ADA001")

        self.assertTrue(
            revoke_session(token)
        )

        self.assertIsNone(
            validate_session(token)
        )

    def test_inactive_employee_session_rejected(self):

        token = self.login("ADA001")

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

    def test_password_change_revokes_sessions(self):

        token = self.login("ADA001")

        result = change_employee_password(
            "ADA001",
            TEST_PASSWORD,
            NEW_PASSWORD,
            NEW_PASSWORD,
        )

        self.assertTrue(result["success"])

        self.assertIsNone(
            validate_session(token)
        )

        old_login = login_employee(
            "ADA001",
            TEST_PASSWORD,
        )

        self.assertFalse(
            old_login["success"]
        )

        new_login = login_employee(
            "ADA001",
            NEW_PASSWORD,
        )

        self.assertTrue(
            new_login["success"]
        )

    def test_admin_reset_revokes_sessions(self):

        employee_token = self.login("ADA001")
        admin_token = self.login("ADMIN001")

        result = reset_employee_password(
            admin_token,
            "ADA001",
        )

        self.assertTrue(result["success"])

        self.assertIsNone(
            validate_session(employee_token)
        )

        reset_login = login_employee(
            "ADA001",
            result["temporary_password"],
        )

        self.assertEqual(
            reset_login["reason"],
            "PASSWORD_CHANGE_REQUIRED",
        )


if __name__ == "__main__":
    unittest.main()