import unittest

from src.password_manager import (
    PasswordPolicyError,
    hash_password,
    verify_password,
    validate_password,
    password_needs_rehash,
    passwords_match,
)


class TestPasswordManager(unittest.TestCase):

    def test_valid_password(self):

        self.assertTrue(
            validate_password(
                "MySecurePassphrase2026!"
            )
        )

    def test_short_password_rejected(self):

        with self.assertRaises(PasswordPolicyError):
            validate_password("Short123")

    def test_common_password_rejected(self):

        with self.assertRaises(PasswordPolicyError):
            validate_password("password1234")

    def test_password_hash_created(self):

        hashed = hash_password(
            "MySecurePassphrase2026!"
        )

        self.assertTrue(
            hashed.startswith("$argon2id$")
        )

    def test_correct_password_verification(self):

        password = "MySecurePassphrase2026!"

        hashed = hash_password(password)

        self.assertTrue(
            verify_password(password, hashed)
        )

    def test_wrong_password_rejected(self):

        hashed = hash_password(
            "MySecurePassphrase2026!"
        )

        self.assertFalse(
            verify_password(
                "WrongPassword2026!",
                hashed,
            )
        )

    def test_unique_hashes(self):

        password = "MySecurePassphrase2026!"

        hash_one = hash_password(password)
        hash_two = hash_password(password)

        self.assertNotEqual(
            hash_one,
            hash_two,
        )

        self.assertTrue(
            verify_password(password, hash_one)
        )

        self.assertTrue(
            verify_password(password, hash_two)
        )

    def test_invalid_hash_rejected(self):

        self.assertFalse(
            verify_password(
                "MySecurePassphrase2026!",
                "invalid_hash",
            )
        )

    def test_rehash_not_required(self):

        hashed = hash_password(
            "MySecurePassphrase2026!"
        )

        self.assertFalse(
            password_needs_rehash(hashed)
        )

    def test_password_confirmation(self):

        self.assertTrue(
            passwords_match(
                "MySecurePassphrase2026!",
                "MySecurePassphrase2026!",
            )
        )

        self.assertFalse(
            passwords_match(
                "MySecurePassphrase2026!",
                "DifferentPassword2026!",
            )
        )


if __name__ == "__main__":
    unittest.main()