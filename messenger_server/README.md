# Messenger server

FastAPI server for the messenger: sign up and login, key bundles for X3DH,
and relaying encrypted messages over a WebSocket. The server only ever sees ciphertext.

## Running it

```bash
python -m venv venv && source venv/bin/activate      # Windows (Git Bash): source venv/Scripts/activate
pip install -r ../requirements.txt                   # includes `websockets`, without it /ws answers 404
```

A `.env` file next to `app/` (it's not committed):

```
DATABASE_URL=sqlite+aiosqlite:///./dev.db
JWT_SECRET=<a long random string, e.g. from: python -c "import secrets; print(secrets.token_hex(32))">
```

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Tables are created on startup. **Delete `dev.db` after changing the models** -
existing tables are not migrated automatically. Client keys currently live only in memory,
so for a fresh demo start with a clean `dev.db` as well.

API docs: http://localhost:8000/docs

The console prints a `RELAY` line for every message: sender, recipient, libsignal message type
and the full ciphertext. There is no plaintext to print - the server never has it.

## Tests

```bash
python -m pytest -q
```

## API

| Method | Path | Auth | What it does |
|---|---|---|---|
| POST | `/auth/register` | - | sign up + public keys (the `KeyBundleAdapter::toRegisterPayload` format) |
| POST | `/auth/login` | - | login: `user_id`, `username`, tokens |
| POST | `/auth/refresh` | - | new access token from a refresh token |
| GET | `/users/{username}` | Bearer | look up a user |
| GET | `/keys/{username}/bundle` | Bearer | bundle for X3DH; each one-time prekey is handed out only once |
| GET | `/keys/one-time/count` | Bearer | how many of your one-time prekeys are left |
| POST | `/keys/one-time` | Bearer | upload more one-time prekeys |
| WS | `/ws?token=<access>` | token in the URL | message relay (format in `app/schemas/messages.py`) |
