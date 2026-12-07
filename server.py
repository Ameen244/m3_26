import socket
from cryptography.exceptions import InvalidSignature, InvalidTag
from datetime import datetime, timezone
from network import HOST, PORT, say, recv_msg
from crypto_utils import decrypt, verify, scan_cryptography_version
from handshake import server_handshake
from pki import setup_keys_once, load_priv, load_truststore
from audit_log import verify_transaction_log, load_seen_txids, append_log, log_rotation

MAX_AGE = 300

def check_transaction(payload, signature, trust, seen):
    client_id, txid, timestamp, message = payload.decode().split('|', 3)
    if client_id not in trust:
        raise ValueError(f"Unknown signatory: {client_id}")
    verify(trust[client_id], signature, payload)
    if not txid or not message:
        raise ValueError("Malformed transaction")
    age = abs((datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)).total_seconds())
    if txid in seen:
        raise ValueError(f"Transaction ID {txid} already processed (replay attack)")
    if age > MAX_AGE:
        raise ValueError("Transaction timestamp outside allowed window (replay attack)")
    return client_id, txid, message

def serve(listener, server_key, trust, seen, rotate_every=None, tamper=False, wire=None):
    conn, addr = listener.accept()
    with conn:
        conn.settimeout(20)
        say(f"Connected by {addr}")
        try:
            rotation, seq = 1, 0
            key = server_handshake(conn, server_key, rotation, tamper)
            log_rotation(key, rotation, "session start")
            conn.sendall(b'H')
            while True:
                packet = recv_msg(conn)
                if rotate_every is not None and seq == rotate_every:
                    if packet != b'ROTATE':
                        raise ValueError("Key rotation required")
                    rotation += 1
                    key = server_handshake(conn, server_key, rotation)
                    seq = 0
                    log_rotation(key, rotation, f"message limit ({rotate_every})")
                    conn.sendall(b'H')
                    continue
                if wire is not None:
                    wire.append(packet)
                try:
                    payload, signature = decrypt(key, packet, seq)
                    client_id, txid, message = check_transaction(payload, signature, trust, seen)
                    index = append_log(server_key, client_id, payload.decode(), signature)
                except Exception as exc:
                    reason = ("AES-GCM decryption/integrity check failed" if isinstance(exc, InvalidTag) else
                              "Client RSA signature verification failed" if isinstance(exc, InvalidSignature) else str(exc).strip() or type(exc).__name__)
                    say(f"REJECTED: {reason}")
                    conn.sendall(b'X')
                    return
                seen.add(txid)
                say(f"Decrypted Transaction: {message}\nSignature verified for '{client_id}', transaction accepted.\nLogged as entry #{index}")
                conn.sendall(b'K')
                seq += 1
        except (ConnectionError, socket.timeout):
            say("Client disconnected; session ended.")
        except Exception as exc:
            say(f"Session rejected: {exc or type(exc).__name__}")

def prepare_server():
    setup_keys_once()
    scan_cryptography_version()
    key = load_priv('server')
    if not verify_transaction_log(key.public_key()):
        raise RuntimeError("Refusing to process transactions: log integrity failure")
    return key, load_truststore(), load_seen_txids()

def listen(port=PORT):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, port))
    listener.listen(1)
    listener.settimeout(20)
    say(f"Server listening on {HOST}:{listener.getsockname()[1]}")
    return listener

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rotate-every', type=int, choices=range(1, 10001), metavar='N')
    args = parser.parse_args()
    state = prepare_server()
    with listen() as listener:
        serve(listener, *state, rotate_every=args.rotate_every)
