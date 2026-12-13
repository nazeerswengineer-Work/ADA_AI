import getpass
import secrets
import string
from contextlib import closing

from src.database import (
    initialize_database,
    get_database_connection,
)
from src.auth_manager import provision_employee_account


ADMIN_ID = "ADMIN001"

initialize_database()

with closing(get_database_connection()) as conn:
    with conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO employees (
                employee_id,
                employee_name,
                department,
                designation,
                is_active
            )
            VALUES (?, ?, ?, ?, 1)
            """,
            (
                ADMIN_ID,
                "Development Administrator",
                "Development",
                "Test Administrator",
            ),
        )

    employee = conn.execute(
        "SELECT is_active FROM employees WHERE employee_id = ?",
        (ADMIN_ID,),
    ).fetchone()

    existing = conn.execute(
        "SELECT 1 FROM user_credentials WHERE employee_id = ?",
        (ADMIN_ID,),
    ).fetchone()

if employee["is_active"] != 1:
    raise SystemExit("Administrator test employee is inactive.")

if existing:
    raise SystemExit(
        "ADMIN001 already has credentials. "
        "Existing account was not overwritten."
    )

alphabet = string.ascii_letters + string.digits + "!@#$%^&*"

temporary_password = "".join(
    secrets.choice(alphabet) for _ in range(24)
)

provision_employee_account(
    ADMIN_ID,
    temporary_password,
)

with closing(get_database_connection()) as conn:
    with conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO user_roles (
                employee_id,
                role
            )
            VALUES (?, 'ADMIN')
            """,
            (ADMIN_ID,),
        )

print("Development administrator created successfully.")
print("Employee ID:", ADMIN_ID)
print("Temporary password:", temporary_password)
print("Change this password at first login.")