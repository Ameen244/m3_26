"""Diffie-Hellman, HKDF, RSA signatures and AES-GCM."""
import os
from importlib.metadata import version
from packaging.version import Version
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from network import say
import warnings
from cryptography.utils import CryptographyDeprecationWarning

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

DH_PEM = b"""-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz
+8yTnc4kmz75fS/jY2MMddj2gbICrsRhetPfHtXV/WVhJDP1H18GbtCFY2VVPe0a
87VXE15/V8k1mE8McODmi3fipona8+/och3xWKE2rec1MKzKT0g6eXq8CrGCsyT7
YdEIqUuyyOP7uWrat2DX9GgdT0Kj3jlN9K5W7edjcrsZCwenyO4KbXCeAvzhzffi
7MA0BM0oNC9hkXL+nOmFg/+OTxIy7vKBg8P+OxtMb61zO7X8vC7CIAXFjvGDfRaD
ssbzSibBsu/6iGtCOGEoXJf//////////wIBAg==
-----END DH PARAMETERS-----
"""
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
DH_PARAMS = serialization.load_pem_parameters(DH_PEM)

def sign(key, data):
    return key.sign(data, PSS, hashes.SHA256())

def verify(key, signature, data):
    key.verify(signature, data, PSS, hashes.SHA256())

def session_key_from(shared, rotation):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=f"bank-session-key|rotation|{rotation}".encode()).derive(shared)

def encrypt(key, payload, signature, seq):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, payload, seq.to_bytes(8, "big")) + signature

def decrypt(key, packet, seq):
    # All enrolled client signing keys in this demo are RSA-2048 (256-byte signatures).
    if len(packet) < 12 + 16 + 256:
        raise ValueError("Truncated transaction")
    nonce, ciphertext, signature = packet[:12], packet[12:-256], packet[-256:]
    return AESGCM(key).decrypt(nonce, ciphertext, seq.to_bytes(8, "big")), signature

def scan_cryptography_version():
    installed, minimum = Version(version("cryptography")), Version("42.0.0")
    say(f"[CRYPTO SCANNER] cryptography installed: {installed}")
    if installed < minimum:
        say(f"[SECURITY ALERT] Below minimum {minimum}; upgrade cryptography.")
        return False
    say(f"[CRYPTO SCANNER] Meets configured minimum security baseline ({minimum}).")
    return True
