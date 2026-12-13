from contextlib import closing

from src.database import get_database_connection
from src.session_manager import validate_session


ROLE_PERMISSIONS = {
    "EMPLOYEE": {
        "VIEW_DASHBOARD",
        "CHANGE_OWN_PASSWORD",
        "UPLOAD_DOCUMENT",
        "PROOFREAD_DOCUMENT",
    },
    "ADMIN": {
        "VIEW_DASHBOARD",
        "CHANGE_OWN_PASSWORD",
        "UPLOAD_DOCUMENT",
        "PROOFREAD_DOCUMENT",
        "VIEW_EMPLOYEE_MASTER",
        "IMPORT_EMPLOYEES",
        "RESET_EMPLOYEE_PASSWORD",
        "UNLOCK_EMPLOYEE_ACCOUNT",
        "VIEW_AUTH_AUDIT",
    },
}


class AuthorizationError(PermissionError):
    """Raised when an operation is not authorized."""


def get_employee_roles(employee_id):
    """
    Retrieve roles from the database.

    Internal lookup only.
    This function does not authenticate a user.
    """

    with closing(get_database_connection()) as conn:

        rows = conn.execute(
            """
            SELECT role
            FROM user_roles
            WHERE employee_id = ?
            """,
            (employee_id,),
        ).fetchall()

    return {row["role"] for row in rows}


def get_authenticated_context(session_token):
    """
    Validate a session and retrieve current roles.
    """

    session = validate_session(session_token)

    if session is None:
        raise AuthorizationError(
            "Authentication required."
        )

    employee_id = session["employee_id"]

    roles = get_employee_roles(employee_id)

    return {
        "employee_id": employee_id,
        "employee_name": session["employee_name"],
        "roles": roles,
        "authenticated": True,
    }


def has_permission(session_token, permission):
    """
    Return True only when an authenticated employee
    has the requested permission.
    """

    if not isinstance(permission, str):
        return False

    try:
        context = get_authenticated_context(
            session_token
        )

    except AuthorizationError:
        return False

    roles = context["roles"]

    for role in roles:

        permissions = ROLE_PERMISSIONS.get(
            role,
            set(),
        )

        if permission in permissions:
            return True

    return False


def require_permission(session_token, permission):
    """
    Enforce authorization before protected operations.

    Returns authenticated context on success.
    Raises AuthorizationError on failure.
    """

    context = get_authenticated_context(
        session_token
    )

    authorized = any(
        permission in ROLE_PERMISSIONS.get(
            role,
            set(),
        )
        for role in context["roles"]
    )

    if not authorized:
        raise AuthorizationError(
            "Permission denied."
        )

    return context