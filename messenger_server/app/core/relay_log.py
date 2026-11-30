"""
Relay log. Shows exactly what the server sees: who writes to whom, the libsignal
message type and the CIPHERTEXT. The server never has the plaintext, so it can't
end up in this log - a simple, visible check that encryption really is end-to-end.
"""

import importlib.util
import logging

logger = logging.getLogger("messenger.relay")


def setup_relay_logging() -> None:
    """Print the relay log to the console next to uvicorn's own log (set up once)."""
    if logger.handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s.%(msecs)03d RELAY %(message)s", datefmt="%H:%M:%S"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def log_queued(sender: str, recipient: str, message_type: int, size: int, ciphertext_b64: str,
               message_id: str) -> None:
    logger.info("%s -> %s | type=%d | %d bytes | id=%s | ciphertext=%s",
                sender, recipient, message_type, size, message_id, ciphertext_b64)


def log_delivered(recipient: str, message_id: str, online: bool, from_queue: bool = False) -> None:
    if from_queue:
        logger.info("delivered to %s from offline queue | id=%s", recipient, message_id)
    elif online:
        logger.info("delivered to %s (online) | id=%s", recipient, message_id)
    else:
        logger.info("%s is offline, kept in queue | id=%s", recipient, message_id)


def log_ack(recipient: str, message_id: str, deleted: bool) -> None:
    logger.info("ack from %s | id=%s | %s", recipient, message_id,
                "deleted from queue" if deleted else "nothing to delete")


def warn_if_no_websocket_support() -> None:
    """uvicorn needs the `websockets` (or `wsproto`) package for WebSocket routes. Without it
    /ws quietly answers 404: clients can register but never connect. Make that loud."""
    if importlib.util.find_spec("websockets") or importlib.util.find_spec("wsproto"):
        return
    logging.getLogger("uvicorn.error").error(
        "No WebSocket library installed - clients won't be able to connect to /ws. "
        "Run: pip install -r requirements.txt")
