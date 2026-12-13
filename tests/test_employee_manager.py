import csv
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from src.employee_manager import (
    validate_employee,
    import_employees_from_csv,
    get_all_employees,
)


class TestEmployeeValidation(unittest.TestCase):

    def test_valid_employee(self):

        employee = {
            "employee_id": "ADA001",
            "employee_name": "Test Employee",
            "department": "Engineering",
            "designation": "Engineer",
            "is_active": "1",
        }

        result = validate_employee(employee)

        self.assertEqual(result["employee_id"], "ADA001")
        self.assertEqual(result["is_active"], 1)

    def test_empty_employee_id(self):

        employee = {
            "employee_id": "",
            "employee_name": "Test Employee",
            "is_active": "1",
        }

        with self.assertRaises(ValueError):
            validate_employee(employee)

    def test_invalid_employee_id(self):

        employee = {
            "employee_id": "ADA@001",
            "employee_name": "Test Employee",
            "is_active": "1",
        }

        with self.assertRaises(ValueError):
            validate_employee(employee)

    def test_empty_employee_name(self):

        employee = {
            "employee_id": "ADA001",
            "employee_name": "",
            "is_active": "1",
        }

        with self.assertRaises(ValueError):
            validate_employee(employee)

    def test_invalid_active_status(self):

        employee = {
            "employee_id": "ADA001",
            "employee_name": "Test Employee",
            "is_active": "5",
        }

        with self.assertRaises(ValueError):
            validate_employee(employee)


class TestEmployeeImport(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.csv_path = (
            Path(self.temp_dir.name) / "employees.csv"
        )

        self.db_path = (
            Path(self.temp_dir.name) / "test_ada.db"
        )

        # Patch database path in the database module.
        self.db_patcher = patch(
            "src.database.DATABASE_PATH",
            self.db_path
        )

        # Patch database path used by the import module.
        self.csv_patcher = patch(
            "src.employee_manager.EMPLOYEE_CSV_FILE",
            self.csv_path
        )

        self.db_patcher.start()
        self.csv_patcher.start()

        self.addCleanup(self.db_patcher.stop)
        self.addCleanup(self.csv_patcher.stop)
        self.addCleanup(self.temp_dir.cleanup)

    def write_csv(self, rows):

        with self.csv_path.open(
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "employee_id",
                    "employee_name",
                    "department",
                    "designation",
                    "is_active",
                ]
            )

            writer.writeheader()
            writer.writerows(rows)

    def test_first_import(self):

        self.write_csv([
            {
                "employee_id": "ADA001",
                "employee_name": "Test Employee",
                "department": "Engineering",
                "designation": "Engineer",
                "is_active": "1",
            }
        ])

        result = import_employees_from_csv()

        self.assertEqual(result["inserted"], 1)
        self.assertEqual(result["updated"], 0)

        employees = get_all_employees()

        self.assertEqual(len(employees), 1)

    def test_repeat_import_no_duplicates(self):

        self.write_csv([
            {
                "employee_id": "ADA001",
                "employee_name": "Test Employee",
                "department": "Engineering",
                "designation": "Engineer",
                "is_active": "1",
            }
        ])

        first = import_employees_from_csv()
        second = import_employees_from_csv()

        self.assertEqual(first["inserted"], 1)
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(second["unchanged"], 1)

    def test_duplicate_employee_ids_rejected(self):

        employee = {
            "employee_id": "ADA001",
            "employee_name": "Test Employee",
            "department": "Engineering",
            "designation": "Engineer",
            "is_active": "1",
        }

        self.write_csv([employee, employee])

        with self.assertRaises(ValueError):
            import_employees_from_csv()

    def test_invalid_csv_does_not_import_partial_data(self):

        self.write_csv([
            {
                "employee_id": "ADA001",
                "employee_name": "Valid Employee",
                "department": "Engineering",
                "designation": "Engineer",
                "is_active": "1",
            },
            {
                "employee_id": "",
                "employee_name": "Invalid Employee",
                "department": "Engineering",
                "designation": "Engineer",
                "is_active": "1",
            },
        ])

        with self.assertRaises(ValueError):
            import_employees_from_csv()

        employees = get_all_employees()

        self.assertEqual(len(employees), 0)

    def test_existing_employee_updated(self):

        self.write_csv([
            {
                "employee_id": "ADA001",
                "employee_name": "Original Name",
                "department": "Engineering",
                "designation": "Engineer",
                "is_active": "1",
            }
        ])

        import_employees_from_csv()

        self.write_csv([
            {
                "employee_id": "ADA001",
                "employee_name": "Updated Name",
                "department": "Engineering",
                "designation": "Senior Engineer",
                "is_active": "1",
            }
        ])

        result = import_employees_from_csv()

        self.assertEqual(result["updated"], 1)

        employees = get_all_employees()

        self.assertEqual(
            employees[0]["employee_name"],
            "Updated Name"
        )


if __name__ == "__main__":
    unittest.main()