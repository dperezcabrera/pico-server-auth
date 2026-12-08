import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from pico_server_auth import wallet_verifier
from pico_server_auth.config import ServerAuthSettings
from pico_server_auth.wallet_verifier import WalletVerifier


@pytest.fixture
def verifier():
    settings = ServerAuthSettings(supported_wallet_algorithms=["ML-DSA-65", "Ed25519", "secp256k1"])
    return WalletVerifier(settings)


def test_unsupported_algorithm(verifier):
    with pytest.raises(ValueError, match="unsupported"):
        verifier.verify("RSA-2048", b"pk", b"msg", b"sig")


def test_ed25519_valid_signature(verifier):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    message = b"test challenge"
    signature = sk.sign(message)

    pk_bytes = pk.public_bytes_raw()
    assert verifier.verify("Ed25519", pk_bytes, message, signature) is True


def test_ed25519_invalid_signature(verifier):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    pk_bytes = pk.public_bytes_raw()
    assert verifier.verify("Ed25519", pk_bytes, b"msg", b"bad" * 22) is False


def test_secp256k1_valid_signature(verifier):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )

    sk = ec.generate_private_key(ec.SECP256K1())
    pk = sk.public_key()
    message = b"test challenge"
    signature = sk.sign(message, ec.ECDSA(hashes.SHA256()))

    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    r, s = decode_dss_signature(signature)
    if s > n // 2:
        signature = encode_dss_signature(r, n - s)

    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pk_bytes = pk.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    assert verifier.verify("secp256k1", pk_bytes, message, signature) is True


def test_secp256k1_high_s_signature_is_rejected(verifier):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )

    sk = ec.generate_private_key(ec.SECP256K1())
    pk = sk.public_key()
    message = b"test challenge"
    signature = sk.sign(message, ec.ECDSA(hashes.SHA256()))

    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    r, s = decode_dss_signature(signature)
    high_s = encode_dss_signature(r, n - s if s <= n // 2 else s)

    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pk_bytes = pk.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    assert verifier.verify("secp256k1", pk_bytes, message, high_s) is False


def test_secp256k1_invalid_signature(verifier):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    sk = ec.generate_private_key(ec.SECP256K1())
    pk_bytes = sk.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    assert verifier.verify("secp256k1", pk_bytes, b"msg", b"bad" * 20) is False


def test_supported_algorithm_without_verifier_raises():
    verifier = WalletVerifier(ServerAuthSettings(supported_wallet_algorithms=["RSA-2048"]))
    with pytest.raises(ValueError, match="no verifier"):
        verifier.verify("RSA-2048", b"pk", b"msg", b"sig")


@pytest.mark.parametrize("algorithm", ["ML-DSA-65", "ML-DSA-87"])
def test_mldsa_signatures(algorithm):
    key_class = getattr(mldsa, algorithm.replace("-", "") + "PrivateKey")
    verifier = WalletVerifier(ServerAuthSettings())
    secret = key_class.generate()
    public = secret.public_key().public_bytes_raw()
    signature = secret.sign(b"test challenge")
    assert verifier.verify(algorithm, public, b"test challenge", signature) is True
    assert verifier.verify(algorithm, public, b"another message", signature) is False
    assert verifier.verify(algorithm, b"short", b"test challenge", signature) is False


@pytest.mark.parametrize("algorithm", ["Ed25519", "secp256k1"])
def test_classical_wallets_are_off_by_default(algorithm):
    with pytest.raises(ValueError, match="unsupported"):
        WalletVerifier(ServerAuthSettings()).verify(algorithm, b"pk", b"msg", b"sig")


def test_build_without_mldsa_raises(monkeypatch):
    class NoBackend:
        @staticmethod
        def from_public_bytes(data):
            raise UnsupportedAlgorithm("no ML-DSA")

    monkeypatch.setitem(wallet_verifier._MLDSA_KEYS, "ML-DSA-65", NoBackend)
    with pytest.raises(RuntimeError, match="ML-DSA-65"):
        WalletVerifier(ServerAuthSettings()).verify("ML-DSA-65", b"pk", b"msg", b"sig")
