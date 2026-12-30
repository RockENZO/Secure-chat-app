"""Chat encryption helpers in encryption.py (AES-256-GCM key wrapped with RSA-OAEP)."""
import base64
import os
import sys
import unittest

from cryptography.exceptions import InvalidTag

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from encryption import decrypt_message, encrypt_message, generate_rsa_keypair  # noqa: E402


def chat(ciphertext, iv, symm_key):
    return {"data": {"type": "chat", "iv": iv, "symm_keys": [symm_key], "chat": ciphertext}}


def flip_last_byte(b64):
    raw = bytearray(base64.b64decode(b64))
    raw[-1] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


class ChatEncryptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private_key, cls.public_key = generate_rsa_keypair()

    def test_round_trip(self):
        for message in ["hello", "", "héllo 👋", "x" * 5000]:
            with self.subTest(length=len(message)):
                self.assertEqual(
                    decrypt_message(chat(*encrypt_message(message, self.public_key)), self.private_key),
                    message,
                )

    def test_wire_format_matches_readme(self):
        ciphertext, iv, symm_key = encrypt_message("hello", self.public_key)
        self.assertEqual(len(base64.b64decode(iv)), 16)
        # Ciphertext is followed by the 16-byte GCM tag.
        self.assertEqual(len(base64.b64decode(ciphertext)), len(b"hello") + 16)
        # 2048-bit RSA-OAEP output.
        self.assertEqual(len(base64.b64decode(symm_key)), 256)

    def test_fresh_key_and_iv_per_message(self):
        first = encrypt_message("same", self.public_key)
        second = encrypt_message("same", self.public_key)
        self.assertNotEqual(first[0], second[0])
        self.assertNotEqual(first[1], second[1])

    def test_tampered_ciphertext_is_rejected(self):
        ciphertext, iv, symm_key = encrypt_message("pay 10", self.public_key)
        with self.assertRaises(InvalidTag):
            decrypt_message(chat(flip_last_byte(ciphertext), iv, symm_key), self.private_key)

    def test_tampered_iv_is_rejected(self):
        ciphertext, iv, symm_key = encrypt_message("pay 10", self.public_key)
        with self.assertRaises(InvalidTag):
            decrypt_message(chat(ciphertext, flip_last_byte(iv), symm_key), self.private_key)

    def test_wrong_private_key_cannot_unwrap(self):
        other_private, _ = generate_rsa_keypair()
        with self.assertRaises(ValueError):
            decrypt_message(chat(*encrypt_message("secret", self.public_key)), other_private)


if __name__ == "__main__":
    unittest.main()
