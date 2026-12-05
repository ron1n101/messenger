"""
WebSocket tests. They use Starlette's synchronous TestClient, which can open WebSockets.
It runs its own event loop, so these tests get their own database too (NullPool: a fresh
connection per request, so nothing gets stuck in another event loop).
"""

import asyncio
import base64
import os
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool
from starlette.websockets import WebSocketDisconnect

from app.core.config import settings
from app.core.connection_manager import manager
from app.db.session import Base, get_db
from app.main import app
from tests.helpers import register_payload


@pytest.fixture()
def ws_client():
    db_path = f"./test_ws_{uuid.uuid4().hex}.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", poolclass=NullPool)

    async def create_tables():
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    asyncio.run(create_tables())
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    # "with" keeps all WebSocket connections in ONE event loop, like on a real server.
    # Without it relaying between connections just hangs.
    # We create the tables ourselves, so startup table creation is off (dev.db stays untouched).
    settings.create_tables_on_startup = False
    try:
        with TestClient(app) as client:
            yield client
    finally:
        settings.create_tables_on_startup = True
        app.dependency_overrides.clear()
        manager._connections.clear()
        asyncio.run(engine.dispose())
        if os.path.exists(db_path):
            os.remove(db_path)


def _register(client: TestClient, username: str) -> dict:
    response = client.post("/auth/register", json=register_payload(username))
    assert response.status_code == 200, response.text
    return response.json()


def _wait_until_processed(websocket) -> None:
    """ack gets no reply. To be sure the server has processed it, send a command it doesn't
know and wait for the error: the server handles messages strictly in order."""
    websocket.send_json({"type": "sync"})
    assert websocket.receive_json()["type"] == "error"


def _ciphertext(text: str = "pretend this is libsignal ciphertext") -> str:
    return base64.b64encode(text.encode()).decode("ascii")


def test_online_delivery_and_ack(ws_client):
    alice = _register(ws_client, "alice_ws")
    bob = _register(ws_client, "bob_ws")

    with ws_client.websocket_connect(f"/ws?token={bob['access_token']}") as bob_ws, \
         ws_client.websocket_connect(f"/ws?token={alice['access_token']}") as alice_ws:

        alice_ws.send_json({"type": "send", "to": "bob_ws", "message_type": 3,
                            "ciphertext": _ciphertext(), "client_message_id": "m1"})

        sent = alice_ws.receive_json()
        assert sent["type"] == "sent"
        assert sent["client_message_id"] == "m1"

        message = bob_ws.receive_json()
        assert message["type"] == "message"
        assert message["id"] == sent["id"]
        assert message["from"] == "alice_ws"
        assert message["from_user_id"] == alice["user_id"]
        assert message["message_type"] == 3
        assert message["ciphertext"] == _ciphertext()
        assert message["timestamp"]

        bob_ws.send_json({"type": "ack", "id": message["id"]})
        _wait_until_processed(bob_ws)

    # After the ack the message is gone: Bob gets nothing old on reconnect.
    # To check, send Bob a new message - it has to be the first thing he receives.
    with ws_client.websocket_connect(f"/ws?token={alice['access_token']}") as alice_ws:
        alice_ws.send_json({"type": "send", "to": "bob_ws", "message_type": 2,
                            "ciphertext": _ciphertext("second"), "client_message_id": "m2"})
        alice_ws.receive_json()
    with ws_client.websocket_connect(f"/ws?token={bob['access_token']}") as bob_ws:
        first = bob_ws.receive_json()
        assert first["ciphertext"] == _ciphertext("second")


def test_offline_messages_are_delivered_on_connect_in_order(ws_client):
    alice = _register(ws_client, "alice_off")
    bob = _register(ws_client, "bob_off")

    with ws_client.websocket_connect(f"/ws?token={alice['access_token']}") as alice_ws:
        for index in range(3):
            alice_ws.send_json({"type": "send", "to": "bob_off", "message_type": 2,
                                "ciphertext": _ciphertext(f"msg {index}"), "client_message_id": str(index)})
            assert alice_ws.receive_json()["type"] == "sent"

    with ws_client.websocket_connect(f"/ws?token={bob['access_token']}") as bob_ws:
        received = [bob_ws.receive_json() for _ in range(3)]
        assert [m["ciphertext"] for m in received] == [_ciphertext(f"msg {i}") for i in range(3)]
        # Ack only the first one.
        bob_ws.send_json({"type": "ack", "id": received[0]["id"]})
        _wait_until_processed(bob_ws)

    # The unacked ones come again - the server doesn't lose messages.
    with ws_client.websocket_connect(f"/ws?token={bob['access_token']}") as bob_ws:
        again = [bob_ws.receive_json() for _ in range(2)]
        assert [m["ciphertext"] for m in again] == [_ciphertext("msg 1"), _ciphertext("msg 2")]


def test_cannot_acknowledge_someone_elses_message(ws_client):
    alice = _register(ws_client, "alice_ack")
    bob = _register(ws_client, "bob_ack")
    _register(ws_client, "eve_ack")
    eve_token = ws_client.post("/auth/login", json={"username": "eve_ack",
                                                    "password": "fakestrongpassword"}).json()["access_token"]

    with ws_client.websocket_connect(f"/ws?token={alice['access_token']}") as alice_ws:
        alice_ws.send_json({"type": "send", "to": "bob_ack", "message_type": 2,
                            "ciphertext": _ciphertext(), "client_message_id": "x"})
        message_id = alice_ws.receive_json()["id"]

    # Eve tries to delete Bob's message.
    with ws_client.websocket_connect(f"/ws?token={eve_token}") as eve_ws:
        eve_ws.send_json({"type": "ack", "id": message_id})
        _wait_until_processed(eve_ws)

    with ws_client.websocket_connect(f"/ws?token={bob['access_token']}") as bob_ws:
        assert bob_ws.receive_json()["id"] == message_id


def test_errors_for_bad_requests(ws_client):
    alice = _register(ws_client, "alice_err")
    _register(ws_client, "bob_err")

    with ws_client.websocket_connect(f"/ws?token={alice['access_token']}") as alice_ws:
        alice_ws.send_json({"type": "send", "to": "nobody_err", "message_type": 2,
                            "ciphertext": _ciphertext(), "client_message_id": "a"})
        error = alice_ws.receive_json()
        assert error["type"] == "error"
        assert error["detail"] == "Recipient not found"
        assert error["client_message_id"] == "a"

        alice_ws.send_json({"type": "send", "to": "bob_err", "message_type": 7,
                            "ciphertext": _ciphertext(), "client_message_id": "b"})
        assert alice_ws.receive_json()["detail"] == "Unknown message_type"

        alice_ws.send_json({"type": "send", "to": "bob_err", "message_type": 2,
                            "ciphertext": "not base64 !!!", "client_message_id": "c"})
        assert alice_ws.receive_json()["type"] == "error"

        alice_ws.send_json({"type": "dance"})
        assert alice_ws.receive_json()["detail"] == "Unknown message type"


@pytest.mark.parametrize("token", ["", "garbage"])
def test_connection_rejected_without_valid_token(ws_client, token):
    with pytest.raises(WebSocketDisconnect) as closed:
        with ws_client.websocket_connect(f"/ws?token={token}") as websocket:
            websocket.receive_json()
    assert closed.value.code == 1008


def test_refresh_token_is_not_accepted_for_websocket(ws_client):
    alice = _register(ws_client, "alice_refresh_ws")
    with pytest.raises(WebSocketDisconnect) as closed:
        with ws_client.websocket_connect(f"/ws?token={alice['refresh_token']}") as websocket:
            websocket.receive_json()
    assert closed.value.code == 1008


def test_relay_log_shows_only_ciphertext(ws_client):
    """Server log: sender, recipient, type and ciphertext - and nothing else."""
    import logging
    from app.core.relay_log import logger as relay_logger

    records: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    handler = Collect()
    relay_logger.addHandler(handler)
    try:
        alice = _register(ws_client, "alice_log")
        bob = _register(ws_client, "bob_log")
        ciphertext = _ciphertext("plaintext the server must never see")
        with ws_client.websocket_connect(f"/ws?token={bob['access_token']}") as bob_ws, \
             ws_client.websocket_connect(f"/ws?token={alice['access_token']}") as alice_ws:
            alice_ws.send_json({"type": "send", "to": "bob_log", "message_type": 2, "ciphertext": ciphertext})
            assert alice_ws.receive_json()["type"] == "sent"
            delivered = bob_ws.receive_json()
            bob_ws.send_json({"type": "ack", "id": delivered["id"]})
            _wait_until_processed(bob_ws)
    finally:
        relay_logger.removeHandler(handler)

    queued = [line for line in records if line.startswith("alice_log -> bob_log")]
    assert len(queued) == 1
    assert "type=2" in queued[0] and f"ciphertext={ciphertext}" in queued[0]
    assert any(line.startswith("delivered to bob_log (online)") for line in records)
    assert any(line.startswith("ack from bob_log") and "deleted from queue" in line for line in records)
    assert not any("plaintext the server must never see" in line for line in records)


def test_sender_is_told_when_message_is_delivered(ws_client):
    alice = _register(ws_client, "alice_dlv")
    bob = _register(ws_client, "bob_dlv")
    with ws_client.websocket_connect(f"/ws?token={bob['access_token']}") as bob_ws, \
         ws_client.websocket_connect(f"/ws?token={alice['access_token']}") as alice_ws:
        alice_ws.send_json({"type": "send", "to": "bob_dlv", "message_type": 2,
                            "ciphertext": _ciphertext(), "client_message_id": "c1"})
        sent = alice_ws.receive_json()
        assert sent["type"] == "sent"

        message = bob_ws.receive_json()
        bob_ws.send_json({"type": "ack", "id": message["id"]})

        delivered = alice_ws.receive_json()
        assert delivered == {"type": "delivered", "id": sent["id"]}

        # A second ack for the same message deletes nothing and sends no second "delivered".
        bob_ws.send_json({"type": "ack", "id": message["id"]})
        _wait_until_processed(bob_ws)
        _wait_until_processed(alice_ws)


def test_idle_connections_dont_hold_database_connections():
    """Regression: every online user used to keep a pooled DB connection for as long as the
WebSocket was open. With a pool of one connection, the second user couldn't even connect."""
    db_path = f"./test_ws_{uuid.uuid4().hex}.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", pool_size=1, max_overflow=0, pool_timeout=2)

    async def create_tables():
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            yield session

    settings.create_tables_on_startup = False
    try:
        with TestClient(app) as client:
            # Tables and the engine have to live in the TestClient's event loop.
            client.portal.call(create_tables)
            app.dependency_overrides[get_db] = override_get_db
            users = [_register(client, f"idle_{i}") for i in range(3)]
            with client.websocket_connect(f"/ws?token={users[0]['access_token']}") as first, \
                 client.websocket_connect(f"/ws?token={users[1]['access_token']}"), \
                 client.websocket_connect(f"/ws?token={users[2]['access_token']}") as third:
                third.send_json({"type": "send", "to": "idle_0", "message_type": 2,
                                 "ciphertext": _ciphertext("still works"), "client_message_id": "x"})
                assert third.receive_json()["type"] == "sent"
                assert first.receive_json()["ciphertext"] == _ciphertext("still works")
            client.portal.call(engine.dispose)
    finally:
        settings.create_tables_on_startup = True
        app.dependency_overrides.clear()
        manager._connections.clear()
        if os.path.exists(db_path):
            os.remove(db_path)
