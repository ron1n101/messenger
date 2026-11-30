"""
Pydantic schemas for sign up and login.
The keys in RegisterRequest use the client's format (KeyBundleAdapter::toRegisterPayload).
"""

from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.keys import OneTimePreKeyPayload, SignedPreKeyPayload


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    identity_key_public: str = Field(min_length=1, max_length=255)
    registration_id: int = Field(ge=1)
    signed_prekey: SignedPreKeyPayload
    one_time_prekeys: list[OneTimePreKeyPayload] = Field(default_factory=list, max_length=500)


class RegisterResponse(BaseModel):
    user_id: UUID
    username: str
    access_token: str
    refresh_token: str


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    user_id: UUID
    username: str
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class RefreshResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class UserPublic(BaseModel):
    """What anyone can learn about a user by name (used to start a chat)."""
    user_id: UUID
    username: str
