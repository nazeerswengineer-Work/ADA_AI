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


class TestSessionDatabase(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_session.db"
        )

        self.db_patcher = patch(
            "src.database.DATABASE_PATH",
            self.db_path
        )

        self.db_patcher.start()

        self.addCleanup(self.db_patcher.stop)

        initialize_database()

    def test_session_table_exists(self):

        with closing(get_database_connection()) as conn:

            row = conn.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                  AND name = 'user_sessions'
                """
            ).fetchone()

            self.assertIsNotNone(row)

    def test_session_columns_exist(self):

        expected = {
            "session_id",
            "employee_id",
            "token_hash",
            "created_at",
            "last_activity_at",
            "expires_at",
            "absolute_expires_at",
            "revoked_at",
        }

        with closing(get_database_connection()) as conn:

            rows = conn.execute(
                "PRAGMA table_info(user_sessions)"
            ).fetchall()

            columns = {
                row["name"]
                for row in rows
            }

            self.assertTrue(
                expected.issubset(columns)
            )

    def test_session_token_unique(self):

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

                conn.execute(
                    """
                    INSERT INTO user_sessions (
                        employee_id,
                        token_hash,
                        created_at,
                        last_activity_at,
                        expires_at,
                        absolute_expires_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "ADA001",
                        "test_token_hash",
                        "2026-01-01T00:00:00+00:00",
                        "2026-01-01T00:00:00+00:00",
                        "2026-01-01T00:30:00+00:00",
                        "2026-01-01T08:00:00+00:00",
                    )
                )

            with self.assertRaises(
                sqlite3.IntegrityError
            ):

                with conn:

                    conn.execute(
                        """
                        INSERT INTO user_sessions (
                            employee_id,
                            token_hash,
                            created_at,
                            last_activity_at,
                            expires_at,
                            absolute_expires_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "ADA001",
                            "test_token_hash",
                            "2026-01-01T00:00:00+00:00",
                            "2026-01-01T00:00:00+00:00",
                            "2026-01-01T00:30:00+00:00",
                            "2026-01-01T08:00:00+00:00",
                        )
                    )

    def test_invalid_employee_session_rejected(self):

        with closing(get_database_connection()) as conn:

            with self.assertRaises(
                sqlite3.IntegrityError
            ):

                with conn:

                    conn.execute(
                        """
                        INSERT INTO user_sessions (
                            employee_id,
                            token_hash,
                            created_at,
                            last_activity_at,
                            expires_at,
                            absolute_expires_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "UNKNOWN001",
                            "another_test_hash",
                            "2026-01-01T00:00:00+00:00",
                            "2026-01-01T00:00:00+00:00",
                            "2026-01-01T00:30:00+00:00",
                            "2026-01-01T08:00:00+00:00",
                        )
                    )

    def test_session_indexes_exist(self):

        with closing(get_database_connection()) as conn:

            rows = conn.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'index'
                  AND tbl_name = 'user_sessions'
                """
            ).fetchall()

            indexes = {
                row["name"]
                for row in rows
            }

            self.assertIn(
                "idx_user_sessions_token",
                indexes
            )

            self.assertIn(
                "idx_user_sessions_employee",
                indexes
            )


if __name__ == "__main__":
    unittest.main()