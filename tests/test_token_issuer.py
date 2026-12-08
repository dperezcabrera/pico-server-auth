import jwt
import pytest
from pico_client_auth.config import AuthClientSettings
from pico_client_auth.token_validator import TokenValidator

from pico_server_auth.config import ServerAuthSettings
from pico_server_auth.mint_audit_store import InMemoryMintAuditStore
from pico_server_auth.token_issuer import TokenIssuer


@pytest.fixture
def settings():
    return ServerAuthSettings(
        issuer="http://test",
        audience="test-aud",
        algorithm="RS256",
        access_token_expire_minutes=5,
        refresh_token_expire_days=1,
    )


@pytest.fixture
def issuer(settings):
    return TokenIssuer(settings, InMemoryMintAuditStore())


def test_issue_access_token(issuer):
    token = issuer.issue_access_token("user@test.com", role="admin")
    assert isinstance(token, str)
    assert len(token) > 50


def test_access_token_claims(issuer, settings):
    token = issuer.issue_access_token("user@test.com", role="admin", extra_claims={"org": "pico"})
    jwks = issuer.jwks()
    key = jwks["keys"][0]

    claims = jwt.decode(
        token,
        jwt.PyJWK(key),
        algorithms=["RS256"],
        audience=settings.audience,
        issuer=settings.issuer,
    )
    assert claims["sub"] == "user@test.com"
    assert claims["role"] == "admin"
    assert claims["org"] == "pico"
    assert claims["iss"] == "http://test"
    assert claims["aud"] == "test-aud"
    assert "exp" in claims
    assert "iat" in claims


def test_issue_refresh_token(issuer):
    token = issuer.issue_refresh_token("user@test.com")
    assert isinstance(token, str)


def test_refresh_token_has_type_claim(issuer, settings):
    token = issuer.issue_refresh_token("user@test.com")
    jwks = issuer.jwks()
    key = jwks["keys"][0]

    claims = jwt.decode(token, jwt.PyJWK(key), algorithms=["RS256"], audience=settings.audience, issuer=settings.issuer)
    assert claims["type"] == "refresh"
    assert claims["sub"] == "user@test.com"


def test_jwks_format(issuer):
    jwks = issuer.jwks()
    assert "keys" in jwks
    assert len(jwks["keys"]) == 1
    key = jwks["keys"][0]
    assert key["kty"] == "RSA"
    assert key["alg"] == "RS256"
    assert key["use"] == "sig"
    assert "n" in key
    assert "e" in key
    assert "kid" in key


def test_jwks_is_stable(issuer):
    jwks1 = issuer.jwks()
    jwks2 = issuer.jwks()
    assert jwks1 == jwks2


def _decode(issuer, settings, token):
    return jwt.decode(
        token,
        jwt.PyJWK(issuer.jwks()["keys"][0]),
        algorithms=["RS256"],
        audience=settings.audience,
        issuer=settings.issuer,
    )


def test_sign_injects_jti(issuer, settings):
    import time

    now = int(time.time())
    payload = {"sub": "s1", "iss": settings.issuer, "aud": settings.audience, "iat": now, "exp": now + 60}
    claims = _decode(issuer, settings, issuer.sign(payload))
    assert claims["sub"] == "s1"
    assert claims["jti"]


def test_sign_preserves_caller_jti(issuer, settings):
    import time

    now = int(time.time())
    payload = {
        "sub": "s1",
        "iss": settings.issuer,
        "aud": settings.audience,
        "iat": now,
        "exp": now + 60,
        "jti": "fixed",
    }
    assert _decode(issuer, settings, issuer.sign(payload))["jti"] == "fixed"


def test_verify_refresh_roundtrip(issuer):
    token = issuer.issue_refresh_token("user@test.com", role="admin")
    claims = issuer.verify_refresh(token)
    assert claims["sub"] == "user@test.com"
    assert claims["role"] == "admin"
    assert claims["type"] == "refresh"


def test_verify_refresh_rejects_access_token(issuer):
    token = issuer.issue_access_token("user@test.com")
    with pytest.raises(ValueError, match="not a refresh token"):
        issuer.verify_refresh(token)


def test_verify_refresh_rejects_expired(issuer, settings):
    import time

    from jwt import ExpiredSignatureError

    now = int(time.time())
    token = issuer.sign(
        {
            "sub": "s1",
            "iss": settings.issuer,
            "aud": settings.audience,
            "iat": now - 120,
            "exp": now - 60,
            "type": "refresh",
        }
    )
    with pytest.raises(ExpiredSignatureError):
        issuer.verify_refresh(token)


def test_refresh_token_without_role_has_no_role_claim(issuer, settings):
    claims = _decode(issuer, settings, issuer.issue_refresh_token("user@test.com"))
    assert "role" not in claims


def test_ephemeral_mints_are_not_audited():
    settings = ServerAuthSettings(access_token_expire_minutes=1, mint_audit_min_ttl_seconds=300)
    audit = InMemoryMintAuditStore()
    TokenIssuer(settings, audit).issue_access_token("user@test.com")
    assert audit.list_recent() == []


def test_long_lived_mints_are_audited():
    settings = ServerAuthSettings(access_token_expire_minutes=60, mint_audit_min_ttl_seconds=300)
    audit = InMemoryMintAuditStore()
    TokenIssuer(settings, audit).issue_access_token("user@test.com", role="admin")
    entry = audit.list_recent()[0]
    assert entry["sub"] == "user@test.com"
    assert entry["role"] == "admin"
    assert entry["kind"] == "access"


def test_audit_failure_never_blocks_mint(settings, caplog):
    class BrokenAudit:
        def append(self, entry):
            raise OSError("disk on fire")

        def list_recent(self, limit=200):
            return []

    issuer = TokenIssuer(settings, BrokenAudit())
    with caplog.at_level("WARNING"):
        token = issuer.issue_access_token("user@test.com")
    assert isinstance(token, str)
    assert "mint audit append failed" in caplog.text


def test_unsupported_algorithm_raises():
    with pytest.raises(ValueError, match="unsupported token algorithm"):
        TokenIssuer(ServerAuthSettings(algorithm="HS256"), InMemoryMintAuditStore())


# ── post-quantum issuing, key persistence and rotation ───────────


def _settings(**overrides):
    return ServerAuthSettings(issuer="http://localhost", audience="test-aud", **overrides)


def _issuer(settings):
    return TokenIssuer(settings, InMemoryMintAuditStore())


async def _client_accepts(issuer, settings, token):
    """Validate with the real pico-client-auth validator against the issuer's JWKS."""
    keys = {k["kid"]: k for k in issuer.jwks()["keys"]}

    class Keys:
        async def get_key(self, kid):
            return keys[kid]

    class NoRevocations:
        async def is_revoked(self, jti):
            return False

    client = AuthClientSettings(issuer=settings.issuer, audience=settings.audience)
    claims, _ = await TokenValidator(client, Keys(), NoRevocations()).validate(token)
    return claims


def test_default_algorithm_is_mldsa87():
    issuer = _issuer(_settings())
    key = issuer.jwks()["keys"][0]
    assert (key["kty"], key["alg"]) == ("AKP", "ML-DSA-87")
    assert jwt.get_unverified_header(issuer.issue_access_token("u"))["alg"] == "ML-DSA-87"


@pytest.mark.asyncio
@pytest.mark.parametrize("algorithm", ["ML-DSA-65", "ML-DSA-87", "RS256"])
async def test_client_validates_issued_tokens(algorithm):
    settings = _settings(algorithm=algorithm)
    issuer = _issuer(settings)
    claims = await _client_accepts(issuer, settings, issuer.issue_access_token("u", role="admin"))
    assert (claims.sub, claims.role) == ("u", "admin")
    assert issuer.verify_refresh(issuer.issue_refresh_token("u"))["sub"] == "u"


def test_in_memory_keys_get_distinct_kids():
    assert _issuer(_settings()).jwks()["keys"][0]["kid"] != _issuer(_settings()).jwks()["keys"][0]["kid"]


def test_keys_survive_a_restart(tmp_path):
    settings = _settings(key_dir=str(tmp_path / "keys"))
    first = _issuer(settings)
    token = first.issue_refresh_token("u")
    restarted = _issuer(settings)
    assert restarted.jwks() == first.jwks()
    assert restarted.verify_refresh(token)["sub"] == "u"
    assert (tmp_path / "keys" / "signing.pem").stat().st_mode & 0o777 == 0o600
    assert [p.name for p in (tmp_path / "keys").iterdir()] == ["signing.pem"]


@pytest.mark.asyncio
async def test_rotation_keeps_previous_key_for_verification(tmp_path):
    old_settings = _settings(key_dir=str(tmp_path), algorithm="RS256")
    old = _issuer(old_settings)
    old_token = old.issue_refresh_token("u")
    (tmp_path / "signing.pem").rename(tmp_path / "previous.pem")

    new_settings = _settings(key_dir=str(tmp_path))
    new = _issuer(new_settings)
    assert [k["alg"] for k in new.jwks()["keys"]] == ["ML-DSA-87", "RS256"]
    assert new.verify_refresh(old_token)["sub"] == "u"
    assert (await _client_accepts(new, new_settings, old_token)).sub == "u"


def test_existing_key_of_another_algorithm_fails_fast(tmp_path):
    _issuer(_settings(key_dir=str(tmp_path), algorithm="RS256"))
    with pytest.raises(ValueError, match="is a RS256 key"):
        _issuer(_settings(key_dir=str(tmp_path)))


def test_verify_refresh_rejects_forged_and_foreign_tokens():
    issuer = _issuer(_settings())
    header, _, signature = issuer.issue_refresh_token("u").split(".")
    other_payload = issuer.issue_refresh_token("admin").split(".")[1]
    with pytest.raises(jwt.InvalidSignatureError):
        issuer.verify_refresh(f"{header}.{other_payload}.{signature}")
    with pytest.raises(jwt.InvalidTokenError, match="unknown signing key"):
        issuer.verify_refresh(_issuer(_settings()).issue_refresh_token("u"))


@pytest.mark.parametrize(
    "overrides,error",
    [
        ({"exp": None}, jwt.MissingRequiredClaimError),
        ({"exp": 1}, jwt.ExpiredSignatureError),
        ({"aud": "other"}, jwt.InvalidAudienceError),
        ({"iss": "other"}, jwt.InvalidIssuerError),
        ({"nbf": 4_000_000_000}, jwt.ImmatureSignatureError),
    ],
)
def test_mldsa_refresh_claims_are_checked(overrides, error):
    settings = _settings()
    issuer = _issuer(settings)
    claims = {"sub": "u", "iss": settings.issuer, "aud": settings.audience, "exp": 4_000_000_000, "type": "refresh"}
    claims = {k: v for k, v in {**claims, **overrides}.items() if v is not None}
    with pytest.raises(error):
        issuer.verify_refresh(issuer.sign(claims))
