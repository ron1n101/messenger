"""
Keys on the server side: handing out X3DH bundles and accepting more one-time prekeys.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import OneTimePreKey, SignedPreKey, User
from app.schemas.keys import OneTimePreKeyPayload, PreKeyBundleResponse, SignedPreKeyPayload


async def get_user_by_username(username: str, db: AsyncSession) -> User:
    result = await db.execute(select(User).where(User.username == username))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


async def take_prekey_bundle(username: str, db: AsyncSession) -> PreKeyBundleResponse:
    """A peer's bundle. A one-time prekey is handed out ONCE and marked as used right away."""
    user = await get_user_by_username(username, db)

    signed = (await db.execute(
        select(SignedPreKey).where(SignedPreKey.user_id == user.id).order_by(SignedPreKey.created_at.desc()).limit(1)
    )).scalar_one_or_none()
    if signed is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User has no signed prekey")

    one_time_payload = None
    # Try to claim the oldest free key. UPDATE ... WHERE used = false makes sure two people
    # asking at the same moment can't both get the same key.
    for _ in range(3):
        candidate = (await db.execute(
            select(OneTimePreKey)
            .where(OneTimePreKey.user_id == user.id, OneTimePreKey.used.is_(False))
            .order_by(OneTimePreKey.key_id)
            .limit(1)
        )).scalar_one_or_none()
        if candidate is None:
            break
        claimed = await db.execute(
            update(OneTimePreKey)
            .where(OneTimePreKey.id == candidate.id, OneTimePreKey.used.is_(False))
            .values(used=True)
        )
        if claimed.rowcount == 1:
            one_time_payload = OneTimePreKeyPayload(key_id=candidate.key_id, public_key=candidate.public_key)
            break
    await db.commit()

    return PreKeyBundleResponse(
        user_id=user.id,
        username=user.username,
        registration_id=user.registration_id,
        device_id=1,
        identity_key=user.identity_key_public,
        signed_prekey=SignedPreKeyPayload(key_id=signed.key_id, public_key=signed.public_key, signature=signed.signature),
        one_time_prekey=one_time_payload,
    )


async def count_unused_prekeys(user: User, db: AsyncSession) -> int:
    result = await db.execute(
        select(func.count()).select_from(OneTimePreKey)
        .where(OneTimePreKey.user_id == user.id, OneTimePreKey.used.is_(False))
    )
    return int(result.scalar_one())


async def upload_one_time_prekeys(user: User, keys: list[OneTimePreKeyPayload], db: AsyncSession) -> int:
    new_ids = [key.key_id for key in keys]
    if len(new_ids) != len(set(new_ids)):
        raise HTTPException(status_code=422, detail="Duplicate one-time prekey ids")

    existing = (await db.execute(
        select(OneTimePreKey.key_id).where(OneTimePreKey.user_id == user.id, OneTimePreKey.key_id.in_(new_ids))
    )).scalars().all()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"Prekey ids already exist: {sorted(existing)}")

    for key in keys:
        db.add(OneTimePreKey(id=uuid.uuid4(), user_id=user.id, key_id=key.key_id, public_key=key.public_key, used=False))
    await db.commit()
    return await count_unused_prekeys(user, db)
