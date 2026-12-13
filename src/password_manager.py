import hmac

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)
from argon2.low_level import Type


MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

COMMON_PASSWORDS = {
    "password123",
    "password1234",
    "123456789012",
    "admin123456",
    "qwerty123456",
    "ada@2026",
}

PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


class PasswordPolicyError(ValueError):
    """Raised when a password violates the password policy."""


def validate_password(password: str) -> bool:
    """
    Validate a new password against the development policy.
    """

    if not isinstance(password, str):
        raise PasswordPolicyError(
            "Password must be a string."
        )

    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must contain at least "
            f"{MIN_PASSWORD_LENGTH} characters."
        )

    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must not exceed "
            f"{MAX_PASSWORD_LENGTH} characters."
        )

    if password.casefold() in COMMON_PASSWORDS:
        raise PasswordPolicyError(
            "This password is too common."
        )

    if "\x00" in password:
        raise PasswordPolicyError(
            "Password contains an unsupported character."
        )

    return True


def hash_password(password: str) -> str:
    """
    Validate and securely hash a new password using Argon2id.
    """

    validate_password(password)

    return PASSWORD_HASHER.hash(password)


def verify_password(
    password: str,
    stored_hash: str,
) -> bool:
    """
    Verify a password against its stored Argon2id hash.

    Returns False for mismatched or invalid hashes.
    """

    if not isinstance(password, str):
        return False

    if not isinstance(stored_hash, str):
        return False

    try:
        return PASSWORD_HASHER.verify(
            stored_hash,
            password,
        )

    except (
        VerifyMismatchError,
        VerificationError,
        InvalidHashError,
    ):
        return False


def password_needs_rehash(stored_hash: str) -> bool:
    """
    Check whether an existing password hash
    requires updating to current Argon2 parameters.
    """

    if not isinstance(stored_hash, str):
        return True

    try:
        return PASSWORD_HASHER.check_needs_rehash(
            stored_hash
        )

    except (InvalidHashError, ValueError):
        return True


def passwords_match(
    first_password: str,
    second_password: str,
) -> bool:
    """
    Compare two password strings without ordinary
    early-exit string comparison.
    """

    if not isinstance(first_password, str):
        return False

    if not isinstance(second_password, str):
        return False

    return hmac.compare_digest(
        first_password.encode("utf-8"),
        second_password.encode("utf-8"),
    )