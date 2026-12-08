Read and follow ./AGENTS.md for project conventions.

## Pico Ecosystem Context

pico-server-auth is an embeddable auth server module for pico-boot applications. It provides:
- JWT issuance (ML-DSA-87 by default; ML-DSA-65, RS256) via `TokenIssuer`
- Wallet challenge/verify login (ML-DSA-65/87; Ed25519 and secp256k1 opt-in) via `WalletVerifier`
- Password-based admin login via `AuthController`
- JWKS endpoint for pico-client-auth token validation
- In-memory `ChallengeStore` with TTL expiry (replaceable via protocol)

It uses:
- `@component`, `@configured` from pico-ioc
- `@controller`, `@get`, `@post` from pico-fastapi
- `@allow_anonymous` from pico-client-auth
- Auto-discovered via `pico_boot.modules` entry point

## Key Components

- **`ServerAuthSettings`**: `@configured(prefix="server_auth")` — issuer, audience, algorithm, TTLs, admin credentials, supported wallet algorithms
- **`AuthController`**: `@controller(prefix="/api/v1/auth")` — endpoints: `/api/v1/auth/jwks`, `/api/v1/auth/challenge`, `/api/v1/auth/sign-in`, `/api/v1/auth/login`
- **`TokenIssuer`**: `@component` — JWT signing, JWKS export (keys from `pico_client_auth.load_keys`)
- **`WalletVerifier`**: `@component` — signature verification for ML-DSA-65/87, Ed25519, secp256k1
- **`ChallengeStore`**: Protocol with `InMemoryChallengeStore` default (`@component(on_missing_selector=ChallengeStore)`)

## Key Reminders

- **NEVER change `version_scheme`** in pyproject.toml. It MUST remain `"post-release"`.
- requires-python >= 3.11
- Commit messages: one line only
- Tokens issued here are compatible with pico-client-auth validation (same issuer/audience)
- `ChallengeStore` is a Protocol — users can replace with Redis/DB by registering their own `@component`
- Signing key from `key_dir` (`signing.pem`) or in memory; `kid` is the RFC 7638 thumbprint
