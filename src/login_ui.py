import streamlit as st

from src.login_service import login_employee

from src.auth_manager import (
    change_employee_password,
)

from src.session_ui import (
    get_current_session,
    set_authenticated_session,
    logout_current_session,
)


def show_login_page():

    st.title("ADA Proofreading System")

    st.subheader("Employee Login")

    st.caption(
        "Secure intranet document proofreading"
    )

    with st.form("employee_login_form"):

        employee_id = st.text_input(
            "Employee ID"
        )

        password = st.text_input(
            "Password",
            type="password",
        )

        submitted = st.form_submit_button(
            "Login",
            type="primary",
        )

    if submitted:

        if not employee_id.strip() or not password:

            st.error(
                "Enter your Employee ID and password."
            )

            return

        result = login_employee(
            employee_id,
            password,
        )

        if result["success"]:

            set_authenticated_session(
                result["session_token"]
            )

            st.rerun()

        elif result["reason"] == "PASSWORD_CHANGE_REQUIRED":

            st.warning(
                "You must change your temporary password "
                "before accessing the application."
            )

            st.session_state[
                "ada_password_change_required"
            ] = True

            st.session_state[
                "ada_password_change_employee"
            ] = result["employee_id"]

            st.rerun()

        else:

            st.error(
                "Login failed. Check your credentials "
                "or contact the administrator."
            )


def show_mandatory_password_change():

    st.title("Mandatory Password Change")

    st.info(
        "Your temporary password must be changed "
        "before accessing the ADA application."
    )

    employee_id = st.session_state.get(
        "ada_password_change_employee"
    )

    if not employee_id:
        st.error(
            "Password-change request expired. "
            "Please log in again."
        )
        return

    with st.form("mandatory_password_change_form"):

        current_password = st.text_input(
            "Current Temporary Password",
            type="password",
        )

        new_password = st.text_input(
            "New Password",
            type="password",
        )

        confirm_password = st.text_input(
            "Confirm New Password",
            type="password",
        )

        submitted = st.form_submit_button(
            "Change Password",
            type="primary",
        )

    if submitted:

        result = change_employee_password(
            employee_id,
            current_password,
            new_password,
            confirm_password,
        )

        if result["success"]:

            st.session_state[
                "ada_password_change_required"
            ] = False

            st.session_state[
                "ada_password_change_employee"
            ] = None

            st.success(
                "Password changed successfully. "
                "Please log in with your new password."
            )

            if st.button("Return to Login"):
                st.rerun()

        else:

            st.error(
                "Password change failed. Verify your "
                "current password and ensure the new "
                "password meets the password policy."
            )


def show_authenticated_home():

    session = get_current_session()

    if session is None:
        st.warning(
            "Your session has expired. "
            "Please log in again."
        )
        return

    st.title("ADA Proofreading System")

    st.success(
        f"Welcome, {session['employee_name']}"
    )

    st.write(
        f"Employee ID: {session['employee_id']}"
    )

    st.info(
        "Authentication successful. "
        "Protected navigation will be enabled "
        "in Step 3.7.3C."
    )

    if st.button("Logout"):

        logout_current_session()

        st.session_state[
            "ada_password_change_required"
        ] = False

        st.session_state[
            "ada_password_change_employee"
        ] = None

        st.rerun()