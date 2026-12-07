"""Authenticated ephemeral DH exchange, repeated for key rotation."""
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import dh
from network import send_msg, recv_msg, say
from pki import PKI, validate_server_certificate
from crypto_utils import DH_PARAMS, sign, verify, session_key_from

def server_handshake(conn, rsa_key, rotation, tamper=False):
    priv = DH_PARAMS.generate_private_key()
    nums = DH_PARAMS.parameter_numbers()
    p, g = nums.p, nums.g
    def message(key):
        return f"{p}:{g}:{key.public_key().public_numbers().y}".encode()
    hs = message(priv)
    signature = sign(rsa_key, hs)
    if tamper:
        hs = message(DH_PARAMS.generate_private_key())
        say("[ATTACKER] Swapped the signed server DH value")
    for data in (Path(PKI, "server_cert.pem").read_bytes(), hs, signature):
        send_msg(conn, data)
    peer = dh.DHPublicNumbers(int(recv_msg(conn)), nums).public_key()
    return session_key_from(priv.exchange(peer), rotation)

def client_handshake(sock, rotation):
    try:
        pub = validate_server_certificate(recv_msg(sock))
        hs, signature = recv_msg(sock), recv_msg(sock)
        verify(pub, signature, hs)
        p, g, y = map(int, hs.decode().split(":"))
        nums = DH_PARAMS.parameter_numbers()
        if (p, g) != (nums.p, nums.g):
            raise ValueError("Unexpected DH group")
        priv = DH_PARAMS.generate_private_key()
        peer = dh.DHPublicNumbers(y, nums).public_key()
        shared = priv.exchange(peer)
    except Exception as exc:
        reason = "Invalid certificate or DH signature (possible MITM)" if isinstance(exc, InvalidSignature) else str(exc).strip() or type(exc).__name__
        say(f"SERVER AUTHENTICATION FAILED: {reason}")
        return None
    send_msg(sock, str(priv.public_key().public_numbers().y).encode())
    say("Server identity verified via PKI signature. Client DH handshake complete.")
    return session_key_from(shared, rotation)
