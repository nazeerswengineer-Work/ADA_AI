import csv
import logging
import re
import sqlite3

from config.settings import EMPLOYEE_CSV_FILE
from src.database import (
    get_database_connection,
    initialize_database,
)
from contextlib import closing

LOGGER = logging.getLogger(__name__)

REQUIRED_COLUMNS = {
    "employee_id",
    "employee_name",
    "department",
    "designation",
    "is_active",
}

EMPLOYEE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


def validate_employee(row):

    employee_id = (row.get("employee_id") or "").strip()
    employee_name = (row.get("employee_name") or "").strip()

    department = (row.get("department") or "").strip()
    designation = (row.get("designation") or "").strip()

    active_value = (row.get("is_active") or "").strip()

    if not employee_id:
        raise ValueError("Employee ID cannot be empty")

    if not EMPLOYEE_ID_PATTERN.fullmatch(employee_id):
        raise ValueError(
            f"Invalid employee ID: {employee_id}"
        )

    if not employee_name:
        raise ValueError(
            f"Employee name missing for {employee_id}"
        )

    if active_value not in ("0", "1"):
        raise ValueError(
            f"Invalid active status for {employee_id}"
        )

    return {
        "employee_id": employee_id,
        "employee_name": employee_name,
        "department": department,
        "designation": designation,
        "is_active": int(active_value),
    }


def import_employees_from_csv():

    if not EMPLOYEE_CSV_FILE.is_file():
        raise FileNotFoundError(
            f"Employee CSV not found: {EMPLOYEE_CSV_FILE}"
        )

    # Read and validate all records before changing database.
    employees = []
    seen_ids = set()

    with open(
        EMPLOYEE_CSV_FILE,
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("Employee CSV has no header")

        missing_columns = REQUIRED_COLUMNS - set(
            reader.fieldnames
        )

        if missing_columns:
            raise ValueError(
                f"Missing CSV columns: {sorted(missing_columns)}"
            )

        for row_number, row in enumerate(reader, start=2):

            try:
                employee = validate_employee(row)

            except ValueError as exc:
                raise ValueError(
                    f"CSV row {row_number}: {exc}"
                ) from exc

            employee_id = employee["employee_id"]

            if employee_id in seen_ids:
                raise ValueError(
                    f"Duplicate employee ID in CSV: {employee_id}"
                )

            seen_ids.add(employee_id)
            employees.append(employee)

    initialize_database()

    inserted = 0
    updated = 0
    unchanged = 0

    with closing(get_database_connection()) as conn:
        with conn:
            cursor = conn.cursor()

            for employee in employees:

                employee_id = employee["employee_id"]

                existing = cursor.execute(
                    """
                    SELECT
                        employee_name,
                        department,
                        designation,
                        is_active
                    FROM employees
                    WHERE employee_id = ?
                    """,
                    (employee_id,)
                ).fetchone()

                if existing is None:

                    cursor.execute(
                        """
                        INSERT INTO employees (
                            employee_id,
                            employee_name,
                            department,
                            designation,
                            is_active
                        )
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            employee["employee_id"],
                            employee["employee_name"],
                            employee["department"],
                            employee["designation"],
                            employee["is_active"],
                        )
                    )

                    inserted += 1

                else:

                    existing_values = (
                        existing["employee_name"],
                        existing["department"],
                        existing["designation"],
                        existing["is_active"],
                    )

                    new_values = (
                        employee["employee_name"],
                        employee["department"],
                        employee["designation"],
                        employee["is_active"],
                    )

                    if existing_values == new_values:
                        unchanged += 1
                        continue

                    cursor.execute(
                        """
                        UPDATE employees
                        SET
                            employee_name = ?,
                            department = ?,
                            designation = ?,
                            is_active = ?,
                            updated_at = CURRENT_TIMESTAMP
                        WHERE employee_id = ?
                        """,
                        (
                            employee["employee_name"],
                            employee["department"],
                            employee["designation"],
                            employee["is_active"],
                            employee_id,
                        )
                    )

                    updated += 1

            conn.commit()

        result = {
            "total_records": len(employees),
            "inserted": inserted,
            "updated": updated,
            "unchanged": unchanged,
    }

    LOGGER.info("Employee import completed: %s", result)

    return result


def get_all_employees():

    initialize_database()

    with closing(get_database_connection()) as conn:

        rows = conn.execute(
            """
            SELECT
                employee_id,
                employee_name,
                department,
                designation,
                is_active
            FROM employees
            ORDER BY employee_id
            """
        ).fetchall()

        return [dict(row) for row in rows]

    initialize_database()

    with get_database_connection() as conn:

        rows = conn.execute(
            """
            SELECT
                employee_id,
                employee_name,
                department,
                designation,
                is_active
            FROM employees
            ORDER BY employee_id
            """
        ).fetchall()

        return [dict(row) for row in rows]

def import_employees_authorized(session_token):
    """
    Import employees only when the caller has
    a valid administrator session.
    """

    from src.access_control import require_permission

    require_permission(
        session_token,
        "IMPORT_EMPLOYEES",
    )

    return import_employees_from_csv()