# Pico-Server-Auth

**Embeddable auth server module for pico-boot applications.**

pico-server-auth provides JWT issuance, wallet-based challenge/verify authentication, password login, and a JWKS endpoint — all as auto-discovered FastAPI controllers that plug into any pico-boot app.

Tokens issued by pico-server-auth are validated by [pico-client-auth](https://github.com/dperezcabrera/pico-client-auth), whether running in the same process or across services.

## Quick Install

```bash
pip install pico-server-auth
```

## 30-Second Example — Embedded Mode

Run pico-server-auth inside your pico-boot application alongside your own controllers:

```python
from fastapi import FastAPI
from pico_boot import init
from pico_ioc import DictSource, configuration

container = init(
    modules=[
        "pico_server_auth",   # Auth server endpoints
        "pico_client_auth",   # JWT validation middleware
        "my_app",             # Your controllers
    ],
    config=configuration(DictSource({
        "server_auth": {
            "issuer": "http://localhost:8100",
            "audience": "my-app",
            "challenge_ttl_seconds": 60,
        },
        "auth_client": {
            "issuer": "http://localhost:8100",
            "audience": "my-app",
            "jwks_endpoint": "http://localhost:8100/api/v1/auth/jwks",
        },
    })),
)
app = container.get(FastAPI)

app.run()
```

This gives you:

| Endpoint | Description |
|---|---|
| `POST /api/v1/auth/challenge` | Request a challenge nonce for wallet auth |
| `POST /api/v1/auth/sign-in` | Verify wallet signature and receive JWT |
| `POST /api/v1/auth/login` | Password login (admin bootstrap) |
| `GET /api/v1/auth/jwks` | JWKS public keys for token validation |

## Supported Wallet Algorithms

- **ML-DSA-87** and **ML-DSA-65** — Post-quantum (NIST FIPS 204), enabled by default
- **Ed25519** and **secp256k1** — not post-quantum, opt-in

## Next Steps

- [Getting Started](getting-started.md) — Installation and setup
- [Wallet Auth Guide](user-guide/wallet-auth.md) — Full challenge/verify flow
- [Embed in App](how-to/embed-in-app.md) — Embed alongside your controllers
- [Configuration Reference](reference/config.md) — All settings

**See it in context**: the [flagship use case](https://dperezcabrera.github.io/pico-boot/flagship/) wires this module into a full order platform together with the rest of the ecosystem.
