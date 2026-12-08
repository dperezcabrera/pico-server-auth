# JWKS Endpoint

The JWKS (JSON Web Key Set) endpoint at `GET /api/v1/auth/jwks` exposes the public keys used by `TokenIssuer` to sign JWTs. This is the bridge between pico-server-auth (token issuer) and pico-client-auth (token validator).

## How It Works

1. `TokenIssuer` loads its signing key from `server_auth.key_dir`, or generates one in memory when that is empty.
2. The public key is served as a JWKS at `/api/v1/auth/jwks`.
3. pico-client-auth's `JWKSClient` fetches this endpoint to obtain the public key.
4. Incoming JWTs are validated using the fetched public key.

## Response Format

```json
{
  "keys": [
    {
      "kty": "AKP",
      "kid": "<RFC 7638 thumbprint>",
      "alg": "ML-DSA-87",
      "use": "sig",
      "pub": "<base64url-encoded ML-DSA public key>"
    }
  ]
}
```

## Fetching JWKS

```python
import httpx

async def fetch_jwks(base_url: str) -> dict:
    async with httpx.AsyncClient() as client:
        resp = await client.get(f"{base_url}/api/v1/auth/jwks")
        resp.raise_for_status()
        return resp.json()
```

## pico-client-auth Configuration

Point pico-client-auth's `jwks_endpoint` at the JWKS endpoint:

**Embedded mode** (same process):

```python
config = {
    "auth_client": {
        "issuer": "http://localhost:8100",
        "audience": "my-app",
        "jwks_endpoint": "http://localhost:8100/api/v1/auth/jwks",
    },
}
```

**Standalone mode** (remote auth service):

```python
config = {
    "auth_client": {
        "issuer": "https://auth.example.com",
        "audience": "my-platform",
        "jwks_endpoint": "https://auth.example.com/api/v1/auth/jwks",
    },
}
```

## Keys and Rotation

The `kid` is the RFC 7638 thumbprint of the public key, so a different key always has a different `kid`.

With `key_dir` empty the key lives in memory and every restart invalidates the tokens. Set it in any real deployment:

- `signing.pem` signs. It is created on first start (PKCS8, mode 0600) if missing.
- Every other `*.pem` in the directory is published and accepted, but never signs.

Replicas must share the directory. Keys are read at startup, so each change below needs a restart.

To rotate without rejecting valid tokens:

1. Generate the new key next to the current one as `next.pem` and restart. It is now published.
2. After validators have refreshed their JWKS cache (`auth_client.jwks_ttl_seconds`), rename `signing.pem` to `previous.pem` and `next.pem` to `signing.pem`, and restart.
3. Delete `previous.pem` once the last token it signed has expired.

```bash
python -c "
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import mldsa
pem = mldsa.MLDSA87PrivateKey.generate().private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
open('next.pem', 'xb').write(pem)
" && chmod 600 next.pem
```

Moving an existing RS256 `key_dir` to ML-DSA: rename `signing.pem` to `previous.pem` before changing `algorithm`; a new key is created and old tokens keep validating. Starting with a `signing.pem` of another algorithm is an error.

## Direct Access (In-Process)

When running in embedded mode, you can also access the JWKS directly from the `TokenIssuer` component without an HTTP call:

```python
from pico_server_auth import TokenIssuer

# Via dependency injection in your own component
class MyComponent:
    def __init__(self, issuer: TokenIssuer):
        jwks = issuer.jwks()
        # {"keys": [{"kty": "AKP", ...}]}
```
