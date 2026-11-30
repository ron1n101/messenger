"""
Sign up and login logic.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, create_refresh_token, hash_password, verify_password
from app.db.models import OneTimePreKey, SignedPreKey, User
from app.schemas.user import LoginRequest, RegisterRequest


async def register_user(payload: RegisterRequest, db: AsyncSession) -> tuple[User, str, str]:
    existing = await db.execute(select(User).where(User.username == payload.username))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already taken")

    key_ids = [key.key_id for key in payload.one_time_prekeys]
    if len(key_ids) != len(set(key_ids)):
        raise HTTPException(status_code=422, detail="Duplicate one-time prekey ids")

    user = User(
        id=uuid.uuid4(),
        username=payload.username,
        password_hash=hash_password(payload.password),
        identity_key_public=payload.identity_key_public,
        registration_id=payload.registration_id,
    )
    db.add(user)
    await db.flush()

    db.add(SignedPreKey(
        id=uuid.uuid4(),
        user_id=user.id,
        key_id=payload.signed_prekey.key_id,
        public_key=payload.signed_prekey.public_key,
        signature=payload.signed_prekey.signature,
    ))

    # key_id comes from the client: that's how libsignal knows which prekey the peer used.
    for key in payload.one_time_prekeys:
        db.add(OneTimePreKey(
            id=uuid.uuid4(),
            user_id=user.id,
            key_id=key.key_id,
            public_key=key.public_key,
            used=False,
        ))

    await db.commit()
    await db.refresh(user)

    return user, create_access_token(user_id=user.id), create_refresh_token(user_id=user.id)


async def authenticate_user(payload: LoginRequest, db: AsyncSession) -> tuple[User, str, str]:
    result = await db.execute(select(User).where(User.username == payload.username))
    user = result.scalar_one_or_none()

    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    return user, create_access_token(user_id=user.id), create_refresh_token(user_id=user.id)
