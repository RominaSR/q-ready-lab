"""Mini application volontairement vulnérable, pour tester l'inventaire du code.
Ne pas utiliser en production."""
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES


def signing_key():
    # Vulnérable à Shor : à remplacer par ML-DSA (ou une double signature)
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def session_key():
    # ECDH sur P-256 : vulnérable, à hybrider avec ML-KEM
    return ec.generate_private_key(ec.SECP256R1())


def legacy_token(data: bytes) -> str:
    # md5 : obsolète même sans ordinateur quantique
    return hashlib.md5(data).hexdigest()


def legacy_cipher(key: bytes):
    return TripleDES(key)


def encrypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    # AES-256-GCM : reste sûr face à Grover
    return AESGCM(key).encrypt(nonce, data, None)
