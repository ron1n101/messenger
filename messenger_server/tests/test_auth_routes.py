import pytest

from tests.helpers import register_payload


@pytest.mark.asyncio
async def test_register_login_refresh_flow(client):
    response = await client.post("/auth/register", json=register_payload("alice_flow_register"))
    assert response.status_code == 200, response.text
    register_data = response.json()
    assert "access_token" in register_data
    assert register_data["username"] == "alice_flow_register"

    response = await client.post("/auth/login", json={"username": "alice_flow_register",
                                                      "password": "fakestrongpassword"})
    assert response.status_code == 200, response.text
    login_data = response.json()
    assert "access_token" in login_data
    assert "refresh_token" in login_data
    # The client needs its own id after login - it used to get lost.
    assert login_data["user_id"] == register_data["user_id"]
    assert login_data["username"] == "alice_flow_register"

    response = await client.post("/auth/refresh", json={"refresh_token": login_data["refresh_token"]})
    assert response.status_code == 200, response.text
    assert "access_token" in response.json()


@pytest.mark.asyncio
async def test_refresh_rejects_access_token(client):
    tokens = (await client.post("/auth/register", json=register_payload("dave_refresh"))).json()
    response = await client.post("/auth/refresh", json={"refresh_token": tokens["access_token"]})
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_login_test_wrong_password(client):
    await client.post("/auth/register", json=register_payload("bob_wrong_password_test2", password="somepassword"))
    response = await client.post("/auth/login", json={"username": "bob_wrong_password_test2",
                                                      "password": "fakepassword"})
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_register_duplicate_username(client):
    payload = register_payload("carol_duplicate_test")
    first = await client.post("/auth/register", json=payload)
    assert first.status_code == 200
    second = await client.post("/auth/register", json=payload)
    assert second.status_code == 409


@pytest.mark.asyncio
async def test_register_rejects_duplicate_prekey_ids(client):
    payload = register_payload("erin_dup_ids")
    payload["one_time_prekeys"][1]["key_id"] = payload["one_time_prekeys"][0]["key_id"]
    response = await client.post("/auth/register", json=payload)
    assert response.status_code == 422
