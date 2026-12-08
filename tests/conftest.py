import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from pico_server_auth.config import ServerAuthSettings
from pico_server_auth.mint_audit_store import InMemoryMintAuditStore
from pico_server_auth.token_issuer import TokenIssuer


@pytest.fixture
def settings():
    return ServerAuthSettings(
        issuer="http://test",
        audience="test",
        challenge_ttl_seconds=30,
        auto_create_admin=True,
        admin_email="admin@test.com",
        admin_password="secret",
    )


@pytest.fixture
def issuer(settings):
    return TokenIssuer(settings, InMemoryMintAuditStore())


@pytest.fixture
def decode_with_jwks():
    """Verify an ML-DSA-87 token against the published JWKS, as a third party would."""

    def _decode(client, token):
        key = client.get("/api/v1/auth/jwks").json()["keys"][0]
        assert jwt.get_unverified_header(token) == {"alg": "ML-DSA-87", "typ": "JWT", "kid": key["kid"]}
        signing_input, _, signature = token.rpartition(".")
        public = mldsa.MLDSA87PublicKey.from_public_bytes(jwt.utils.base64url_decode(key["pub"]))
        public.verify(jwt.utils.base64url_decode(signature), signing_input.encode())
        return jwt.decode(token, options={"verify_signature": False})

    return _decode
