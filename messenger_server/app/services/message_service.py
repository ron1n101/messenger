"""
Message queue. The server only stores ciphertext and deletes it as soon as the recipient
acks it. The server can't read the messages.
"""

import base64
import binascii
import threading
import time
import uuid
from datetime import timezone

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import QueuedMessage, User


class InvalidCiphertext(ValueError):
    pass


_sequence_lock = threading.Lock()
_last_sequence = 0


def next_sequence() -> int:
    """Strictly increasing number: time in nanoseconds, but always bigger than the last one."""
    global _last_sequence
    with _sequence_lock:
        _last_sequence = max(time.time_ns(), _last_sequence + 1)
        return _last_sequence


def decode_ciphertext(text: str) -> bytes:
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as error:
        raise InvalidCiphertext("ciphertext is not valid base64") from error
    if not data:
        raise InvalidCiphertext("ciphertext is empty")
    return data


async def queue_message(sender: User, recipient: User, message_type: int, ciphertext: bytes,
                        db: AsyncSession) -> QueuedMessage:
    message = QueuedMessage(
        id=uuid.uuid4(),
        sender_id=sender.id,
        recipient_id=recipient.id,
        sequence=next_sequence(),
        message_type=message_type,
        ciphertext_blob=ciphertext,
        delivered=False,
    )
    db.add(message)
    await db.commit()
    await db.refresh(message)
    return message


async def pending_messages_for(user: User, db: AsyncSession) -> list[tuple[QueuedMessage, User]]:
    result = await db.execute(
        select(QueuedMessage, User)
        .join(User, User.id == QueuedMessage.sender_id)
        .where(QueuedMessage.recipient_id == user.id)
        .order_by(QueuedMessage.sequence)
    )
    return [(row[0], row[1]) for row in result.all()]


async def acknowledge_message(user: User, message_id: str, db: AsyncSession) -> uuid.UUID | None:
    """Delete a delivered message. Only the recipient can delete it.
Returns the sender's id (so we can tell them "delivered"), or None if there was nothing to delete."""
    try:
        message_uuid = uuid.UUID(message_id)
    except ValueError:
        return None
    message = (await db.execute(
        select(QueuedMessage).where(QueuedMessage.id == message_uuid, QueuedMessage.recipient_id == user.id)
    )).scalar_one_or_none()
    if message is None:
        return None
    sender_id = message.sender_id
    await db.execute(delete(QueuedMessage).where(QueuedMessage.id == message_uuid))
    await db.commit()
    return sender_id


def to_wire(message: QueuedMessage, sender: User) -> dict:
    created = message.created_at
    if created is not None and created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return {
        "type": "message",
        "id": str(message.id),
        "from": sender.username,
        "from_user_id": str(sender.id),
        "message_type": message.message_type,
        "ciphertext": base64.b64encode(message.ciphertext_blob).decode("ascii"),
        "timestamp": created.isoformat() if created else None,
    }
