import streamlit as st
import pandas as pd

from src.employee_manager import (
    get_all_employees,
    import_employees_from_csv,
)


def show_employee_management():

    st.title("Employee Management")

    st.caption(
        "ADA Proofreading System - Employee Master"
    )

    st.subheader("Employee Statistics")

    employees = get_all_employees()

    total = len(employees)

    active = sum(
        1 for employee in employees
        if employee["is_active"] == 1
    )

    inactive = total - active

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Employees", total)
    col2.metric("Active Employees", active)
    col3.metric("Inactive Employees", inactive)

    st.divider()

    st.subheader("Employee Master Records")

    if employees:

        df = pd.DataFrame(employees)

        df["is_active"] = df["is_active"].map({
            1: "Active",
            0: "Inactive"
        })

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No employee records available.")

    st.divider()

    st.subheader("Employee CSV Import")

    st.warning(
        "Development mode only. "
        "Employee import will be restricted "
        "to administrators after authentication "
        "is implemented."
    )

    st.caption(
        "Import source: data/employees.csv"
    )

    if st.button(
        "Import Employees from CSV",
        type="primary"
    ):

        try:

            result = import_employees_from_csv()

            st.success(
                "Employee import completed successfully."
            )

            st.write("Import Summary")

            st.json(result)

            st.rerun()

        except (ValueError, FileNotFoundError) as exc:

            st.error(
                f"Employee import failed: {exc}"
            )

        except Exception:

            st.error(
                "Employee import failed due to "
                "an unexpected error."
            )