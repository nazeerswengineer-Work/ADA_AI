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

from src.access_control import AuthorizationError

from src.employee_manager import (
    import_employees_authorized,
)


TEST_PASSWORD = "SecureDevelopmentPass2026!"


class TestProtectedNavigation(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_navigation.db"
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

    def test_employee_import_denied(self):

        with self.assertRaises(AuthorizationError):
            import_employees_authorized(
                self.employee_token
            )

    def test_invalid_session_import_denied(self):

        with self.assertRaises(AuthorizationError):
            import_employees_authorized(
                "invalid_token"
            )

    def test_revoked_session_import_denied(self):

        revoke_session(
            self.admin_token
        )

        with self.assertRaises(AuthorizationError):
            import_employees_authorized(
                self.admin_token
            )

    def test_admin_import_permission_allowed(self):

        # Verify authorization without modifying CSV or DB.
        from src.access_control import require_permission

        context = require_permission(
            self.admin_token,
            "IMPORT_EMPLOYEES",
        )

        self.assertEqual(
            context["employee_id"],
            "ADMIN001",
        )


if __name__ == "__main__":
    unittest.main()