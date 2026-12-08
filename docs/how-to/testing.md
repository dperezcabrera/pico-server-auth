# Testing with pico-server-auth

How to test your application that uses pico-server-auth in pytest.

## Setup

Install test dependencies:

```bash
pip install pico-server-auth[test]
pip install httpx pytest pytest-asyncio
```

## End-to-End Test with AsyncClient

Use httpx `AsyncClient` with `ASGITransport` to test the full auth flow without a running server.

```python
import pytest
from httpx import ASGITransport, AsyncClient
from fastapi import FastAPI
from pico_boot import init
from pico_ioc import DictSource, configuration


@pytest.fixture
def app():
    container = init(
        modules=["pico_server_auth", "pico_client_auth", "my_app"],
        config=configuration(DictSource({
            "server_auth": {
                "issuer": "http://testserver",
                "audience": "test",
                "auto_create_admin": True,
                "admin_email": "test@test.com",
                "admin_password": "test123",
                "challenge_ttl_seconds": 300,
            },
            "auth_client": {
                "issuer": "http://testserver",
                "audience": "test",
                "jwks_endpoint": "http://testserver/api/v1/auth/jwks",
            },
        })),
    )
    return container.get(FastAPI)


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c


@pytest.mark.asyncio
async def test_admin_login(client):
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "test@test.com", "password": "test123"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "access_token" in data
    assert "refresh_token" in data


@pytest.mark.asyncio
async def test_protected_endpoint_with_token(client):
    # Login to get a token
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "test@test.com", "password": "test123"},
    )
    token = login_resp.json()["access_token"]

    # Access protected endpoint
    resp = await client.get(
        "/api/profile",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
```

## Testing Wallet Auth Flow

```python
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey


@pytest.mark.asyncio
async def test_wallet_auth_mldsa65(client):
    # The wallet id is the SHA-256 of the public key
    private_key = MLDSA65PrivateKey.generate()
    public_key = private_key.public_key().public_bytes_raw()
    address = hashlib.sha256(public_key).hexdigest()

    # 1. Request challenge
    resp = await client.post(
        "/api/v1/auth/challenge",
        json={"address": address},
    )
    assert resp.status_code == 200
    challenge = resp.json()["challenge"]

    # 2. Sign challenge
    signature_hex = private_key.sign(challenge.encode("utf-8")).hex()

    # 3. Verify and login
    resp = await client.post(
        "/api/v1/auth/sign-in",
        json={
            "address": address,
            "public_key": public_key.hex(),
            "signature": signature_hex,
            "challenge": challenge,
            "algorithm": "ML-DSA-65",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["address"] == address
    assert data["algorithm"] == "ML-DSA-65"
    assert "access_token" in data


@pytest.mark.asyncio
async def test_expired_challenge(client):
    address = "0xTestWallet002"

    # Request challenge
    resp = await client.post("/api/v1/auth/challenge", json={"address": address})
    challenge = resp.json()["challenge"]

    # Try to use a wrong nonce
    resp = await client.post(
        "/api/v1/auth/sign-in",
        json={
            "address": address,
            "public_key": "aa" * 32,
            "signature": "bb" * 64,
            "challenge": "wrong-nonce",
            "algorithm": "ML-DSA-65",
        },
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == "invalid or expired challenge"
```

## Unit Testing Components Directly

You can also test components in isolation:

```python
from pico_server_auth import (
    InMemoryChallengeStore,
    ServerAuthSettings,
    TokenIssuer,
    WalletVerifier,
)
from pico_server_auth.mint_audit_store import InMemoryMintAuditStore


def test_challenge_store():
    settings = ServerAuthSettings(challenge_ttl_seconds=60)
    store = InMemoryChallengeStore(settings)

    nonce = store.create("0xTest")
    assert store.validate("0xTest", nonce) is True
    # Second validation fails (single-use)
    assert store.validate("0xTest", nonce) is False


def test_token_issuer():
    settings = ServerAuthSettings(
        issuer="http://test",
        audience="test",
        access_token_expire_minutes=15,
    )
    issuer = TokenIssuer(settings, InMemoryMintAuditStore())

    token = issuer.issue_access_token(subject="user@test.com", role="admin")
    assert isinstance(token, str)
    assert token.count(".") == 2  # JWT format

    jwks = issuer.jwks()
    assert len(jwks["keys"]) == 1
    assert jwks["keys"][0]["alg"] == "ML-DSA-87"
```
