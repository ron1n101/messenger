"""
WebSocket message format (JSON).

Client -> server:
  {"type": "send", "to": "bob", "message_type": 3, "ciphertext": "<base64>", "client_message_id": "abc"}
  {"type": "ack", "id": "<message uuid>"}

Server -> client:
  {"type": "message", "id": "<uuid>", "from": "alice", "from_user_id": "<uuid>",
   "message_type": 3, "ciphertext": "<base64>", "timestamp": "<ISO 8601>"}
  {"type": "sent", "client_message_id": "abc", "id": "<uuid>"}
  {"type": "delivered", "id": "<uuid>"}   - the recipient acked the message
  {"type": "error", "detail": "...", "client_message_id": "abc" | null}

The server can NOT read ciphertext: it's libsignal ciphertext.
"""

from typing import Literal

from pydantic import BaseModel, Field

# libsignal message types (protocol.h): CIPHERTEXT_SIGNAL_TYPE = 2, CIPHERTEXT_PREKEY_TYPE = 3.
SIGNAL_MESSAGE_TYPES = (2, 3)


class SendMessage(BaseModel):
    type: Literal["send"]
    to: str = Field(min_length=1, max_length=64)
    message_type: int
    ciphertext: str = Field(min_length=1, max_length=256 * 1024)
    client_message_id: str | None = Field(default=None, max_length=64)


class AckMessage(BaseModel):
    type: Literal["ack"]
    id: str
