from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa
from pico_ioc import component

from pico_server_auth.config import ServerAuthSettings

_MLDSA_KEYS = {"ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}


@component
class WalletVerifier:
    """Verifies wallet signatures for challenge-response auth.

    ML-DSA-65 and ML-DSA-87 (FIPS 204) are enabled by default; Ed25519 and
    secp256k1 are not post-quantum and have to be listed in the settings.
    """

    def __init__(self, settings: ServerAuthSettings):
        self._supported = set(settings.supported_wallet_algorithms)

    def verify(self, algorithm: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if algorithm not in self._supported:
            raise ValueError(f"unsupported wallet algorithm: {algorithm}")

        if algorithm in _MLDSA_KEYS:
            return self._verify_mldsa(algorithm, public_key, message, signature)
        elif algorithm == "Ed25519":
            return self._verify_ed25519(public_key, message, signature)
        elif algorithm == "secp256k1":
            return self._verify_secp256k1(public_key, message, signature)
        else:
            raise ValueError(f"no verifier for algorithm: {algorithm}")

    @staticmethod
    def _verify_mldsa(algorithm: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            _MLDSA_KEYS[algorithm].from_public_bytes(public_key).verify(signature, message)
            return True
        except UnsupportedAlgorithm as exc:
            raise RuntimeError(f"{algorithm} needs a cryptography build with OpenSSL 3.5+") from exc
        except (InvalidSignature, ValueError):
            return False

    @staticmethod
    def _verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            pk = Ed25519PublicKey.from_public_bytes(public_key)
            pk.verify(signature, message)
            return True
        except Exception:
            return False

    # Order of the secp256k1 curve (n). Signatures with S > n//2 are the
    # "high-S" half and are rejected as non-canonical to remove ECDSA
    # signature malleability (a valid (r, S) can be flipped to (r, n-S)).
    _SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

    @staticmethod
    def _verify_secp256k1(public_key: bytes, message: bytes, signature: bytes) -> bool:
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.asymmetric.utils import (
                decode_dss_signature,
            )

            # SECURITY: enforce low-S / canonical signatures to kill ECDSA
            # malleability. Reject before the cryptographic check so a
            # high-S variant of an otherwise-valid signature is refused.
            _, s = decode_dss_signature(signature)
            if s > WalletVerifier._SECP256K1_N // 2:
                return False

            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), public_key)
            pk.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False
