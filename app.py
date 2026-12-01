import streamlit as st

from src.database import initialize_database
from src.health_check import run_health_check

initialize_database()

st.set_page_config(
    page_title="ADA Proofreading System",
    layout="wide"
)

st.title("ADA Proofreading System")

health = run_health_check()

st.subheader("System Health")

if health["ollama_server"]:
    st.success("Ollama Connected")
else:
    st.error("Ollama Not Available")

st.write(health)