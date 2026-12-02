"""
Load test for the relay: N users online at the same time, each sending messages to the next one.

Starts its own server (uvicorn, clean temporary SQLite database), registers N users over REST,
connects N WebSockets and measures:
  - delivery latency: from "send" leaving the sender to "message" arriving at the recipient
  - throughput: messages relayed per second for the whole system
  - offline queue: how long it takes to hand over K queued messages when a user comes online

The ciphertext is random bytes of the size of a real 1 KB libsignal message (1024 + 67 bytes);
the server doesn't look inside anyway. The send time is in the first 8 bytes so the receiver can
compute the latency.

    python bench/relay_bench.py > relay.csv
"""

import asyncio
import base64
import json
import os
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import websockets

SERVER_DIR = Path(__file__).resolve().parent.parent
MESSAGE_BYTES = 1024 + 67
SEND_RATE_PER_CLIENT = 20  # messages per second per user


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fake_key() -> str:
    return base64.b64encode(b"\x05" + os.urandom(32)).decode()


def register_payload(name: str) -> dict:
    return {
        "username": name,
        "password": "bench-password-1",
        "identity_key_public": fake_key(),
        "registration_id": 1,
        "signed_prekey": {"key_id": 1, "public_key": fake_key(),
                          "signature": base64.b64encode(os.urandom(64)).decode()},
        "one_time_prekeys": [{"key_id": 1, "public_key": fake_key()}],
    }


def payload() -> str:
    body = struct.pack("<d", time.perf_counter()) + os.urandom(MESSAGE_BYTES - 8)
    return base64.b64encode(body).decode()


def sent_at(ciphertext: str) -> float:
    return struct.unpack("<d", base64.b64decode(ciphertext)[:8])[0]


def row(experiment: str, param, metric: str, value: float) -> None:
    print(f"{experiment},{param},{metric},{value:.3f}", flush=True)


class Server:
    def __init__(self) -> None:
        self.port = free_port()
        self.tmp = tempfile.TemporaryDirectory()
        env = dict(os.environ,
                   DATABASE_URL=f"sqlite+aiosqlite:///{self.tmp.name}/bench.db",
                   JWT_SECRET=secrets.token_hex(32))
        self.log = open(Path(self.tmp.name) / "server.log", "w")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(self.port), "--log-level", "warning"],
            cwd=SERVER_DIR, env=env, stdout=self.log, stderr=subprocess.STDOUT)
        self.url = f"http://127.0.0.1:{self.port}"

    async def wait(self) -> None:
        async with httpx.AsyncClient() as http:
            for _ in range(100):
                try:
                    if (await http.get(self.url + "/health")).status_code == 200:
                        return
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.1)
        raise RuntimeError("server didn't start")

    def stop(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()
        self.tmp.cleanup()


async def register_users(server: Server, names: list[str]) -> dict[str, str]:
    tokens = {}
    async with httpx.AsyncClient(timeout=30) as http:
        for name in names:
            r = await http.post(server.url + "/auth/register", json=register_payload(name))
            r.raise_for_status()
            tokens[name] = r.json()["access_token"]
    return tokens


async def connect(server: Server, token: str):
    return await websockets.connect(f"ws://127.0.0.1:{server.port}/ws?token={token}", max_size=None)


async def online_test(n: int, per_client: int) -> None:
    """N users online, everyone sends `per_client` messages to the next user."""
    server = Server()
    try:
        await server.wait()
        names = [f"user{i:04d}" for i in range(n)]
        tokens = await register_users(server, names)
        sockets = {name: await connect(server, tokens[name]) for name in names}
        latencies: list[float] = []
        expected = n * per_client
        done = asyncio.Event()

        async def reader(ws):
            async for raw in ws:
                frame = json.loads(raw)
                if frame["type"] == "message":
                    latencies.append((time.perf_counter() - sent_at(frame["ciphertext"])) * 1000)
                    await ws.send(json.dumps({"type": "ack", "id": frame["id"]}))
                    if len(latencies) >= expected:
                        done.set()

        async def writer(i: int, ws):
            to = names[(i + 1) % n]
            for k in range(per_client):
                await ws.send(json.dumps({"type": "send", "to": to, "message_type": 2,
                                          "ciphertext": payload(), "client_message_id": str(k)}))
                await asyncio.sleep(1 / SEND_RATE_PER_CLIENT)

        readers = [asyncio.create_task(reader(ws)) for ws in sockets.values()]
        start = time.perf_counter()
        await asyncio.gather(*(writer(i, sockets[name]) for i, name in enumerate(names)))
        try:
            await asyncio.wait_for(done.wait(), timeout=120)
        except asyncio.TimeoutError:
            pass
        elapsed = time.perf_counter() - start
        for t in readers:
            t.cancel()
        for ws in sockets.values():
            await ws.close()

        lat = sorted(latencies)
        row("R1_online", n, "delivered", len(lat))
        row("R1_online", n, "expected", expected)
        row("R1_online", n, "latency_median_ms", statistics.median(lat))
        row("R1_online", n, "latency_p95_ms", lat[int(len(lat) * 0.95) - 1])
        row("R1_online", n, "latency_max_ms", lat[-1])
        row("R1_online", n, "throughput_msg_per_s", len(lat) / elapsed)
    finally:
        server.stop()


async def offline_test(queued: int) -> None:
    """Bob is offline while Alice sends `queued` messages; then Bob connects and gets all of them."""
    server = Server()
    try:
        await server.wait()
        tokens = await register_users(server, ["alice", "bob"])
        alice = await connect(server, tokens["alice"])
        start = time.perf_counter()
        for k in range(queued):
            await alice.send(json.dumps({"type": "send", "to": "bob", "message_type": 2,
                                         "ciphertext": payload(), "client_message_id": str(k)}))
        confirmed = 0
        while confirmed < queued:  # wait until the server stored every message
            if json.loads(await alice.recv())["type"] == "sent":
                confirmed += 1
        row("R2_offline", queued, "store_all_ms", (time.perf_counter() - start) * 1000)

        start = time.perf_counter()
        bob = await connect(server, tokens["bob"])
        received = 0
        while received < queued:
            frame = json.loads(await bob.recv())
            if frame["type"] == "message":
                received += 1
                await bob.send(json.dumps({"type": "ack", "id": frame["id"]}))
        row("R2_offline", queued, "flush_all_ms", (time.perf_counter() - start) * 1000)
        await alice.close()
        await bob.close()
    finally:
        server.stop()


async def main() -> None:
    print("experiment,param,metric,value")
    for n in (2, 10, 50, 100, 200):
        await online_test(n, per_client=40)
    for queued in (100, 1000):
        await offline_test(queued)


if __name__ == "__main__":
    asyncio.run(main())
