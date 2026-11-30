import pytest
from pydantic import ValidationError

from app.schemas.user import RegisterRequest
from tests.helpers import register_payload


def test_register_request_valid():
    payload = RegisterRequest(**register_payload("alice"))
    assert payload.username == "alice"
    assert payload.signed_prekey.key_id == 1
    assert [key.key_id for key in payload.one_time_prekeys] == [1, 2, 3]


def test_register_request_username_tooshort():
    with pytest.raises(ValidationError):
        RegisterRequest(**register_payload("al"))


def test_register_request_username_bad_characters():
    with pytest.raises(ValidationError):
        RegisterRequest(**register_payload("alice smith"))


def test_register_request_password_tooshort():
    with pytest.raises(ValidationError):
        RegisterRequest(**register_payload("alice", password="1234"))


def test_register_request_requires_signed_prekey():
    data = register_payload("alice")
    del data["signed_prekey"]
    with pytest.raises(ValidationError):
        RegisterRequest(**data)
