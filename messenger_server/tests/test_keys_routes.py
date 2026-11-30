import pytest

from tests.helpers import auth_header, fake_key, register_payload


async def _register(client, username: str, one_time_count: int = 3) -> tuple[dict, dict]:
    payload = register_payload(username, one_time_count)
    response = await client.post("/auth/register", json=payload)
    assert response.status_code == 200, response.text
    return payload, response.json()


@pytest.mark.asyncio
async def test_bundle_returns_uploaded_keys(client):
    bob_payload, bob = await _register(client, "bob_keys")
    _, alice = await _register(client, "alice_keys")

    response = await client.get("/keys/bob_keys/bundle", headers=auth_header(alice["access_token"]))
    assert response.status_code == 200, response.text
    bundle = response.json()

    assert bundle["user_id"] == bob["user_id"]
    assert bundle["username"] == "bob_keys"
    assert bundle["registration_id"] == bob_payload["registration_id"]
    assert bundle["device_id"] == 1
    assert bundle["identity_key"] == bob_payload["identity_key_public"]
    assert bundle["signed_prekey"] == bob_payload["signed_prekey"]
    # The key with the lowest id goes first.
    assert bundle["one_time_prekey"] == bob_payload["one_time_prekeys"][0]


@pytest.mark.asyncio
async def test_one_time_prekey_is_given_out_only_once(client):
    bob_payload, _ = await _register(client, "bob_once", one_time_count=2)
    _, alice = await _register(client, "alice_once")
    headers = auth_header(alice["access_token"])

    first = (await client.get("/keys/bob_once/bundle", headers=headers)).json()
    second = (await client.get("/keys/bob_once/bundle", headers=headers)).json()
    third = (await client.get("/keys/bob_once/bundle", headers=headers)).json()

    assert first["one_time_prekey"]["key_id"] == 1
    assert second["one_time_prekey"]["key_id"] == 2
    # Out of keys - the bundle is still returned, just without a one-time prekey.
    assert third["one_time_prekey"] is None
    assert third["signed_prekey"] == bob_payload["signed_prekey"]


@pytest.mark.asyncio
async def test_prekey_count_and_upload(client):
    _, bob = await _register(client, "bob_upload", one_time_count=2)
    _, alice = await _register(client, "alice_upload")
    bob_headers = auth_header(bob["access_token"])

    assert (await client.get("/keys/one-time/count", headers=bob_headers)).json() == {"count": 2}
    await client.get("/keys/bob_upload/bundle", headers=auth_header(alice["access_token"]))
    assert (await client.get("/keys/one-time/count", headers=bob_headers)).json() == {"count": 1}

    upload = {"one_time_prekeys": [{"key_id": 10, "public_key": fake_key()},
                                   {"key_id": 11, "public_key": fake_key()}]}
    response = await client.post("/keys/one-time", json=upload, headers=bob_headers)
    assert response.status_code == 200, response.text
    assert response.json() == {"count": 3}

    # Uploading the same ids again is a conflict.
    response = await client.post("/keys/one-time", json=upload, headers=bob_headers)
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_find_user_and_unknown_user(client):
    _, bob = await _register(client, "bob_find")
    _, alice = await _register(client, "alice_find")
    headers = auth_header(alice["access_token"])

    response = await client.get("/users/bob_find", headers=headers)
    assert response.status_code == 200
    assert response.json() == {"user_id": bob["user_id"], "username": "bob_find"}

    assert (await client.get("/users/nobody_here", headers=headers)).status_code == 404
    assert (await client.get("/keys/nobody_here/bundle", headers=headers)).status_code == 404


@pytest.mark.asyncio
async def test_keys_require_authentication(client):
    await _register(client, "bob_auth")
    assert (await client.get("/keys/bob_auth/bundle")).status_code == 401
    assert (await client.get("/keys/bob_auth/bundle", headers=auth_header("garbage"))).status_code == 401
    assert (await client.get("/keys/one-time/count")).status_code == 401

    # A refresh token instead of an access token - not allowed either.
    _, alice = await _register(client, "alice_auth")
    assert (await client.get("/keys/bob_auth/bundle", headers=auth_header(alice["refresh_token"]))).status_code == 401
