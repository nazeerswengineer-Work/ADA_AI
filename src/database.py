import sqlite3
import logging

from pathlib import Path
from contextlib import closing

from config.settings import DATABASE_PATH


LOGGER = logging.getLogger(__name__)


def initialize_database():

    # Ensure database directory exists
    Path(DATABASE_PATH).parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Explicitly close SQLite connection
    with closing(sqlite3.connect(DATABASE_PATH)) as conn:

        with conn:

            cursor = conn.cursor()

            cursor.execute("PRAGMA foreign_keys = ON")

            # Existing system information table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS system_info (
                    id INTEGER PRIMARY KEY,
                    created_on TEXT
                )
                """
            )

            # Existing employee master table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS employees (

                    employee_id TEXT PRIMARY KEY,

                    employee_name TEXT NOT NULL,

                    department TEXT,

                    designation TEXT,

                    is_active INTEGER NOT NULL DEFAULT 1
                        CHECK (is_active IN (0, 1)),

                    created_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP,

                    updated_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP

                )
                """
            )

            # Authentication credentials
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS user_credentials (

                    employee_id TEXT PRIMARY KEY,

                    password_hash TEXT NOT NULL,

                    must_change_password INTEGER NOT NULL
                        DEFAULT 1
                        CHECK (must_change_password IN (0, 1)),

                    failed_login_attempts INTEGER NOT NULL
                        DEFAULT 0
                        CHECK (failed_login_attempts >= 0),

                    locked_until TEXT,

                    password_changed_at TEXT,

                    created_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP,

                    updated_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP,

                    FOREIGN KEY (employee_id)
                        REFERENCES employees(employee_id)

                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS password_history (
                    history_id INTEGER PRIMARY KEY AUTOINCREMENT,

                    employee_id TEXT NOT NULL,

                    password_hash TEXT NOT NULL,

                    created_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP,

                    FOREIGN KEY (employee_id)
                        REFERENCES employees(employee_id)
                )
                """
            )

            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_password_history_employee
                ON password_history (employee_id, history_id DESC)
                """
            )

            # User authorization roles
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS user_roles (

                    employee_id TEXT NOT NULL,

                    role TEXT NOT NULL
                        CHECK (role IN ('ADMIN', 'EMPLOYEE')),

                    assigned_at TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP,

                    PRIMARY KEY (employee_id, role),

                    FOREIGN KEY (employee_id)
                        REFERENCES employees(employee_id)

                )
                """
            )

            # Authentication audit events
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS authentication_audit (

                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,

                    employee_id TEXT,

                    event_type TEXT NOT NULL,

                    event_time TEXT NOT NULL
                        DEFAULT CURRENT_TIMESTAMP,

                    details TEXT

                )
                """
            )

            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS
                    idx_auth_audit_employee_time
                ON authentication_audit (
                    employee_id,
                    event_time
                )
                """
            )

            # Server-side authentication sessions
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS user_sessions (

                    session_id INTEGER PRIMARY KEY AUTOINCREMENT,

                    employee_id TEXT NOT NULL,

                    token_hash TEXT NOT NULL UNIQUE,

                    created_at TEXT NOT NULL,

                    last_activity_at TEXT NOT NULL,

                    expires_at TEXT NOT NULL,

                    absolute_expires_at TEXT NOT NULL,

                    revoked_at TEXT,

                    FOREIGN KEY (employee_id)
                        REFERENCES employees(employee_id)

                )
                """
            )

            # Efficient lookup by session token
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS
                    idx_user_sessions_token
                ON user_sessions (token_hash)
                """
            )

            # Efficient employee session management
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS
                    idx_user_sessions_employee
                ON user_sessions (employee_id, revoked_at)
                """
            )

    LOGGER.info(
        "Database initialized successfully"
    )


def get_database_connection():

    conn = sqlite3.connect(DATABASE_PATH)

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    return conn