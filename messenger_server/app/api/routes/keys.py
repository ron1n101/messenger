"""
Keys: a peer's bundle for X3DH, uploading and counting one-time prekeys.
All routes need a logged-in user (access token in Authorization: Bearer ...).
"""

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import get_current_user
from app.db.models import User
from app.db.session import get_db
from app.schemas.keys import OneTimePreKeysUpload, PreKeyBundleResponse, PreKeyCountResponse
from app.schemas.user import UserPublic
from app.services.key_service import count_unused_prekeys, get_user_by_username, take_prekey_bundle, upload_one_time_prekeys

router = APIRouter(tags=["keys"])


@router.get("/users/{username}", response_model=UserPublic)
async def find_user(username: str, _: User = Depends(get_current_user),
                    db: AsyncSession = Depends(get_db)) -> UserPublic:
    user = await get_user_by_username(username, db)
    return UserPublic(user_id=user.id, username=user.username)


@router.get("/keys/{username}/bundle", response_model=PreKeyBundleResponse)
async def get_prekey_bundle(username: str, _: User = Depends(get_current_user),
                            db: AsyncSession = Depends(get_db)) -> PreKeyBundleResponse:
    return await take_prekey_bundle(username, db)


@router.get("/keys/one-time/count", response_model=PreKeyCountResponse)
async def get_prekey_count(current: User = Depends(get_current_user),
                           db: AsyncSession = Depends(get_db)) -> PreKeyCountResponse:
    return PreKeyCountResponse(count=await count_unused_prekeys(current, db))


@router.post("/keys/one-time", response_model=PreKeyCountResponse)
async def add_one_time_prekeys(payload: OneTimePreKeysUpload, current: User = Depends(get_current_user),
                               db: AsyncSession = Depends(get_db)) -> PreKeyCountResponse:
    return PreKeyCountResponse(count=await upload_one_time_prekeys(current, payload.one_time_prekeys, db))
