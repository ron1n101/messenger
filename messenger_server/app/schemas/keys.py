"""
Key schemas. Same format the client produces (KeyBundleAdapter):
every key and signature is a base64 string, every prekey has an id (key_id).
"""

from uuid import UUID

from pydantic import BaseModel, Field


class SignedPreKeyPayload(BaseModel):
    key_id: int = Field(ge=0)
    public_key: str = Field(min_length=1, max_length=255)
    signature: str = Field(min_length=1, max_length=255)


class OneTimePreKeyPayload(BaseModel):
    key_id: int = Field(ge=0)
    public_key: str = Field(min_length=1, max_length=255)


class PreKeyBundleResponse(BaseModel):
    """A peer's bundle for X3DH (server -> client)."""
    user_id: UUID
    username: str
    registration_id: int
    device_id: int = 1
    identity_key: str
    signed_prekey: SignedPreKeyPayload
    # None when the peer has run out of one-time prekeys.
    one_time_prekey: OneTimePreKeyPayload | None = None


class OneTimePreKeysUpload(BaseModel):
    """Uploading fresh one-time prekeys once the old ones are used up."""
    one_time_prekeys: list[OneTimePreKeyPayload] = Field(min_length=1, max_length=500)


class PreKeyCountResponse(BaseModel):
    """How many unused one-time prekeys are left on the server."""
    count: int
