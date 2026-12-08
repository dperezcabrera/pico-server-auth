"""Example: wallet login flow (ML-DSA-65).

Requires a running pico-server-auth instance.
Run the standalone example first, then:
    python examples/wallet_login.py
"""

import hashlib

import httpx
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

BASE = "http://localhost:8100"


def main():
    sk = MLDSA65PrivateKey.generate()
    pk = sk.public_key()
    address = hashlib.sha256(pk.public_bytes_raw()).hexdigest()  # the wallet id

    with httpx.Client() as client:
        # 1. Request challenge
        r = client.post(f"{BASE}/api/v1/auth/challenge", json={"address": address})
        r.raise_for_status()
        nonce = r.json()["challenge"]
        print(f"Challenge: {nonce[:16]}...")

        # 2. Sign the nonce
        signature = sk.sign(nonce.encode("utf-8"))

        # 3. Verify and get JWT
        r = client.post(
            f"{BASE}/api/v1/auth/sign-in",
            json={
                "address": address,
                "public_key": pk.public_bytes_raw().hex(),
                "signature": signature.hex(),
                "challenge": nonce,
                "algorithm": "ML-DSA-65",
            },
        )
        r.raise_for_status()
        token = r.json()
        print(f"Address: {token['address']}")
        print(f"Token: {token['access_token'][:50]}...")

        # 4. Use the token
        r = client.get(
            f"{BASE}/api/v1/auth/jwks",
            headers={"Authorization": f"Bearer {token['access_token']}"},
        )
        print(f"JWKS: {r.status_code}")


if __name__ == "__main__":
    main()
