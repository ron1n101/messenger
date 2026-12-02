"""
WebSocket /ws?token=<access token>: relays encrypted messages.

How delivery works:
1. The sender sends "send" -> the server FIRST stores the ciphertext in the queue and replies "sent".
2. If the recipient is online, it gets a "message" right away.
3. The recipient replies "ack" -> the server deletes the message from the queue and, if the
   sender is online, tells them "delivered".
4. If the recipient was offline, they get everything from the queue when they connect.
So nothing gets lost even if the recipient drops off in the middle of a delivery.
"""

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect, status
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.connection_manager import manager
from app.core.relay_log import log_ack, log_delivered, log_queued
from app.core.security import user_from_access_token
from app.db.models import User
from app.db.session import get_db
from app.schemas.messages import SIGNAL_MESSAGE_TYPES, AckMessage, SendMessage
from app.services.message_service import (InvalidCiphertext, acknowledge_message, decode_ciphertext,
                                          pending_messages_for, queue_message, to_wire)

router = APIRouter(tags=["ws"])


async def _send_error(websocket: WebSocket, detail: str, client_message_id: str | None = None) -> None:
    await websocket.send_json({"type": "error", "detail": detail, "client_message_id": client_message_id})


async def _handle_send(websocket: WebSocket, sender: User, raw: dict, db: AsyncSession) -> None:
    try:
        request = SendMessage.model_validate(raw)
    except ValidationError:
        await _send_error(websocket, "Invalid send message", raw.get("client_message_id"))
        return

    if request.message_type not in SIGNAL_MESSAGE_TYPES:
        await _send_error(websocket, "Unknown message_type", request.client_message_id)
        return

    recipient = (await db.execute(select(User).where(User.username == request.to))).scalar_one_or_none()
    if recipient is None:
        await _send_error(websocket, "Recipient not found", request.client_message_id)
        return

    try:
        ciphertext = decode_ciphertext(request.ciphertext)
    except InvalidCiphertext as error:
        await _send_error(websocket, str(error), request.client_message_id)
        return

    message = await queue_message(sender, recipient, request.message_type, ciphertext, db)
    log_queued(sender.username, recipient.username, request.message_type, len(ciphertext), request.ciphertext,
               str(message.id))
    await websocket.send_json({"type": "sent", "client_message_id": request.client_message_id, "id": str(message.id)})
    online = await manager.send_to(recipient.id, to_wire(message, sender))
    log_delivered(recipient.username, str(message.id), online)


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = "", db: AsyncSession = Depends(get_db)) -> None:
    user = await user_from_access_token(token, db) if token else None
    if user is None:
        # 1008 = Policy Violation: bad or expired token.
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    await manager.connect(user.id, websocket)
    try:
        # Whatever arrived while the user was offline.
        for message, sender in await pending_messages_for(user, db):
            await websocket.send_json(to_wire(message, sender))
            log_delivered(user.username, str(message.id), True, from_queue=True)

        while True:
            # Give the pooled database connection back while we wait for the client. An online
            # user who isn't sending anything must not hold one: the pool is small (15 by
            # default), and the 16th user would hang on connect.
            await db.close()
            raw = await websocket.receive_json()
            if not isinstance(raw, dict):
                await _send_error(websocket, "Message must be a JSON object")
                continue
            kind = raw.get("type")
            if kind == "send":
                await _handle_send(websocket, user, raw, db)
            elif kind == "ack":
                try:
                    ack = AckMessage.model_validate(raw)
                except ValidationError:
                    await _send_error(websocket, "Invalid ack")
                    continue
                sender_id = await acknowledge_message(user, ack.id, db)
                log_ack(user.username, ack.id, sender_id is not None)
                if sender_id is not None:
                    # "Delivered" tick for the sender (if they're online right now).
                    await manager.send_to(sender_id, {"type": "delivered", "id": ack.id})
            else:
                await _send_error(websocket, "Unknown message type")
    except WebSocketDisconnect:
        pass
    except ValueError:
        # Not JSON - close the connection.
        await websocket.close(code=status.WS_1003_UNSUPPORTED_DATA)
    finally:
        manager.disconnect(user.id, websocket)
