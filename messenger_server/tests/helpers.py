"""Shared helpers for the server tests."""

import base64
import os


def fake_key(prefix: int = 0x05, length: int = 33) -> str:
    """Looks like a real public key from the client: base64 of 33 bytes (0x05 + 32 random ones)."""
    return base64.b64encode(bytes([prefix]) + os.urandom(length - 1)).decode("ascii")


def register_payload(username: str, one_time_count: int = 3, password: str = "fakestrongpassword") -> dict:
    return {
        "username": username,
        "password": password,
        "identity_key_public": fake_key(),
        "registration_id": 1234,
        "signed_prekey": {
            "key_id": 1,
            "public_key": fake_key(),
            "signature": base64.b64encode(os.urandom(64)).decode("ascii"),
        },
        "one_time_prekeys": [{"key_id": i + 1, "public_key": fake_key()} for i in range(one_time_count)],
    }


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
