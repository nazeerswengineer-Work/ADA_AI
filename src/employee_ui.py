import streamlit as st
import pandas as pd

from src.access_control import (
    require_permission,
    AuthorizationError,
)

from src.employee_manager import (
    get_all_employees,
    import_employees_authorized,
)


def show_employee_management(session_token):

    try:
        require_permission(
            session_token,
            "VIEW_EMPLOYEE_MASTER",
        )

    except AuthorizationError:
        st.error(
            "Access denied. Administrator permission required."
        )
        st.stop()

    st.title("Employee Management")

    st.caption(
        "ADA Proofreading System - Employee Master"
    )

    employees = get_all_employees()

    total = len(employees)

    active = sum(
        1 for employee in employees
        if employee["is_active"] == 1
    )

    inactive = total - active

    st.subheader("Employee Statistics")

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
            0: "Inactive",
        })

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True,
        )

    else:
        st.info("No employee records available.")

    st.divider()

    st.subheader("Employee CSV Import")

    st.caption(
        "Import source: data/employees.csv"
    )

    if st.button(
        "Import Employees from CSV",
        type="primary",
    ):

        try:
            result = import_employees_authorized(
                session_token
            )

            st.session_state[
                "ada_last_import_result"
            ] = result

            st.rerun()

        except AuthorizationError:
            st.error(
                "Administrator authorization required."
            )

        except (ValueError, FileNotFoundError) as exc:
            st.error(
                f"Employee import failed: {exc}"
            )

        except Exception:
            st.error(
                "Employee import failed unexpectedly."
            )

    if "ada_last_import_result" in st.session_state:

        st.success(
            "Employee import completed successfully."
        )

        st.json(
            st.session_state["ada_last_import_result"]
        )

        if st.button("Clear Import Result"):
            del st.session_state["ada_last_import_result"]
            st.rerun()