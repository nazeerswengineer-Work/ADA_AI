import streamlit as st

from src.session_manager import (
    validate_session,
    revoke_session,
)


SESSION_TOKEN_KEY = "ada_session_token"


def initialize_session_state():
    """
    Initialize Streamlit authentication state.
    """

    if SESSION_TOKEN_KEY not in st.session_state:
        st.session_state[SESSION_TOKEN_KEY] = None


def get_current_session():
    """
    Validate the current server-side session.
    """

    initialize_session_state()

    token = st.session_state.get(
        SESSION_TOKEN_KEY
    )

    if not token:
        return None

    session = validate_session(token)

    if session is None:
        st.session_state[SESSION_TOKEN_KEY] = None

    return session


def set_authenticated_session(token):
    """
    Store a token after successful authentication.
    """

    if validate_session(token) is None:
        raise PermissionError(
            "Cannot establish an invalid session."
        )

    st.session_state[SESSION_TOKEN_KEY] = token


def logout_current_session():
    """
    Revoke the active session and clear local state.
    """

    token = st.session_state.get(
        SESSION_TOKEN_KEY
    )

    if token:
        revoke_session(token)

    st.session_state[SESSION_TOKEN_KEY] = None