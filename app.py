import streamlit as st

from src.database import initialize_database
from src.health_check import run_health_check
from src.employee_ui import show_employee_management


st.set_page_config(
    page_title="ADA Proofreading System",
    layout="wide"
)


initialize_database()


st.sidebar.title("ADA Proofreading System")

page = st.sidebar.radio(
    "Navigation",
    [
        "System Health",
        "Employee Management"
    ]
)


if page == "System Health":

    st.title("ADA Proofreading System")

    health = run_health_check()

    st.subheader("System Health")

    if health["ollama_server"]:
        st.success("Ollama Connected")
    else:
        st.error("Ollama Not Available")

    st.write(health)


elif page == "Employee Management":

    show_employee_management()
