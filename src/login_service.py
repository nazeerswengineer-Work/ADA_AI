from src.auth_manager import authenticate_employee
from src.session_manager import create_session


def login_employee(employee_id, password):
    """
    Authenticate an employee and create a session
    only after successful credential verification.
    """

    result = authenticate_employee(
        employee_id,
        password,
    )

    if not result["authenticated"]:
        return {
            "success": False,
            "reason": result.get(
                "reason",
                "INVALID_CREDENTIALS",
            ),
        }

    if result["must_change_password"]:
        return {
            "success": False,
            "reason": "PASSWORD_CHANGE_REQUIRED",
            "employee_id": result["employee_id"],
        }

    try:
        session_token = create_session(
            result["employee_id"]
        )

    except PermissionError:
        return {
            "success": False,
            "reason": "SESSION_CREATION_DENIED",
        }

    return {
        "success": True,
        "reason": "LOGIN_SUCCESS",
        "session_token": session_token,
        "employee_id": result["employee_id"],
        "employee_name": result["employee_name"],
    }