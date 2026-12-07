"""Create, sign and encrypt client transactions."""
import socket, uuid
from datetime import datetime, timezone
from network import HOST, PORT, say, send_msg, recv_exact
from crypto_utils import sign, encrypt
from handshake import client_handshake
from pki import load_priv

DEFAULT_TX = 'TRANSFER 500 USD TO ACCOUNT 9876'

def build_payload(client_id, message):
    timestamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    return f'{client_id}|{uuid.uuid4().hex}|{timestamp}|{message}'.encode()

def client_main(host, port, messages, client_id='client_A', key_name='client_A',
                rotate_every=None, corrupt=False, replay=False, replay_id=False):
    rsa_key = load_priv(key_name)
    with socket.create_connection((host, port), timeout=20) as sock:
        rotation, seq = 1, 0
        key = client_handshake(sock, rotation)
        if key is None or recv_exact(sock, 1) != b'H':
            return False
        for message in messages:
            if rotate_every is not None and seq == rotate_every:
                send_msg(sock, b'ROTATE')
                rotation += 1
                key = client_handshake(sock, rotation)
                if key is None or recv_exact(sock, 1) != b'H':
                    return False
                seq = 0
            payload = build_payload(client_id, message)
            signature = sign(rsa_key, payload)
            packet = encrypt(key, payload, signature, seq)
            if corrupt:
                packet = packet[:20] + bytes([packet[20] ^ 1]) + packet[21:]
                say('(test) Flipped one ciphertext bit')
            say(f'Sending signed and encrypted transaction: {message}')
            send_msg(sock, packet)
            if recv_exact(sock, 1) != b'K':
                say('The server rejected the transaction.')
                return False
            seq += 1
            if replay or replay_id:
                say('(test) Resending identical packet' if replay else '(test) Re-encrypting the same signed transaction ID')
                send_msg(sock, packet if replay else encrypt(key, payload, signature, seq))
                accepted = recv_exact(sock, 1) == b'K'
                say('Unexpected acceptance' if accepted else 'The server rejected the replay.')
                return accepted
        return True

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('messages', nargs='*', default=[DEFAULT_TX])
    parser.add_argument('--rotate-every', type=int, choices=range(1, 10001), metavar='N')
    args = parser.parse_args()
    raise SystemExit(0 if client_main(HOST, PORT, args.messages, rotate_every=args.rotate_every) else 1)
