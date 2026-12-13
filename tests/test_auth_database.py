import sqlite3
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from contextlib import closing

from src.database import (
    initialize_database,
    get_database_connection,
)


class TestAuthenticationDatabase(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_auth.db"
        )

        self.db_patcher = patch(
            "src.database.DATABASE_PATH",
            self.db_path
        )

        self.db_patcher.start()

        self.addCleanup(self.db_patcher.stop)

        initialize_database()

    def test_authentication_tables_created(self):

        with closing(get_database_connection()) as conn:

            rows = conn.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            ).fetchall()

            tables = {row["name"] for row in rows}

            expected = {
                "system_info",
                "employees",
                "user_credentials",
                "user_roles",
                "authentication_audit",
            }

            self.assertTrue(
                expected.issubset(tables)
            )

    def test_foreign_keys_enabled(self):

        with closing(get_database_connection()) as conn:

            result = conn.execute(
                "PRAGMA foreign_keys"
            ).fetchone()

            self.assertEqual(result[0], 1)

    def test_credentials_require_valid_employee(self):

        with closing(get_database_connection()) as conn:

            with self.assertRaises(
                sqlite3.IntegrityError
            ):

                conn.execute(
                    """
                    INSERT INTO user_credentials (
                        employee_id,
                        password_hash
                    )
                    VALUES (?, ?)
                    """,
                    (
                        "UNKNOWN001",
                        "dummy_test_hash",
                    )
                )

    def test_employee_credentials_created(self):

        with closing(get_database_connection()) as conn:

            with conn:

                conn.execute(
                    """
                    INSERT INTO employees (
                        employee_id,
                        employee_name
                    )
                    VALUES (?, ?)
                    """,
                    (
                        "ADA001",
                        "Test Employee",
                    )
                )

                conn.execute(
                    """
                    INSERT INTO user_credentials (
                        employee_id,
                        password_hash
                    )
                    VALUES (?, ?)
                    """,
                    (
                        "ADA001",
                        "dummy_test_hash",
                    )
                )

            row = conn.execute(
                """
                SELECT must_change_password
                FROM user_credentials
                WHERE employee_id = ?
                """,
                ("ADA001",)
            ).fetchone()

            self.assertEqual(
                row["must_change_password"],
                1
            )

    def test_invalid_role_rejected(self):

        with closing(get_database_connection()) as conn:

            with conn:

                conn.execute(
                    """
                    INSERT INTO employees (
                        employee_id,
                        employee_name
                    )
                    VALUES (?, ?)
                    """,
                    ("ADA001", "Test Employee")
                )

            with self.assertRaises(
                sqlite3.IntegrityError
            ):

                conn.execute(
                    """
                    INSERT INTO user_roles (
                        employee_id,
                        role
                    )
                    VALUES (?, ?)
                    """,
                    ("ADA001", "SUPERUSER")
                )

    def test_audit_event_created(self):

        with closing(get_database_connection()) as conn:

            with conn:

                conn.execute(
                    """
                    INSERT INTO authentication_audit (
                        employee_id,
                        event_type,
                        details
                    )
                    VALUES (?, ?, ?)
                    """,
                    (
                        "ADA001",
                        "LOGIN_FAILED",
                        "Invalid credentials",
                    )
                )

            row = conn.execute(
                """
                SELECT event_type
                FROM authentication_audit
                WHERE employee_id = ?
                """,
                ("ADA001",)
            ).fetchone()

            self.assertEqual(
                row["event_type"],
                "LOGIN_FAILED"
            )


if __name__ == "__main__":
    unittest.main()