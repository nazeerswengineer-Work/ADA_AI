import streamlit as st

from src.database import initialize_database
from src.health_check import run_health_check

from src.access_control import (
    has_permission,
    require_permission,
    AuthorizationError,
)

from src.session_ui import (
    initialize_session_state,
    get_current_session,
    logout_current_session,
    SESSION_TOKEN_KEY,
)

from src.login_ui import (
    show_login_page,
    show_mandatory_password_change,
)

from src.employee_ui import show_employee_management


st.set_page_config(
    page_title="ADA Proofreading System",
    layout="wide",
)


initialize_database()
initialize_session_state()


def show_dashboard(session):

    st.title("ADA Proofreading System")

    st.success(
        f"Welcome, {session['employee_name']}"
    )

    st.write(
        f"Employee ID: {session['employee_id']}"
    )

    st.info(
        "Authentication successful. "
        "Document proofreading features "
        "will be added in the next phase."
    )


def show_system_health():

    st.title("System Health")

    health = run_health_check()

    if health["ollama_server"]:
        st.success("Ollama Connected")
    else:
        st.error("Ollama Not Available")

    st.json(health)


def show_protected_application(session):

    session_token = st.session_state.get(
        SESSION_TOKEN_KEY
    )

    try:
        require_permission(
            session_token,
            "VIEW_DASHBOARD",
        )

    except AuthorizationError:
        st.error(
            "Your account does not have application access."
        )
        return

    st.sidebar.title("ADA Proofreading System")

    st.sidebar.caption(
        f"Employee: {session['employee_id']}"
    )

    pages = [
        "Dashboard",
        "System Health",
    ]

    if has_permission(
        session_token,
        "VIEW_EMPLOYEE_MASTER",
    ):
        pages.append(
            "Employee Management"
        )

    page = st.sidebar.radio(
        "Navigation",
        pages,
    )

    if st.sidebar.button("Logout"):

        logout_current_session()

        st.session_state.pop(
            "ada_last_import_result",
            None,
        )

        st.rerun()

    if page == "Dashboard":

        show_dashboard(session)

    elif page == "System Health":

        require_permission(
            session_token,
            "VIEW_DASHBOARD",
        )

        show_system_health()

    elif page == "Employee Management":

        show_employee_management(
            session_token
        )


if st.session_state.get(
    "ada_password_change_required",
    False,
):

    show_mandatory_password_change()

else:

    session = get_current_session()

    if session is None:

        show_login_page()

    else:

        show_protected_application(
            session
        )