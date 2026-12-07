import argparse
from threading import Thread
from network import HOST, say
from server import listen, serve, prepare_server
from client import client_main, DEFAULT_TX
from crypto_utils import DH_PARAMS, scan_cryptography_version
from audit_log import verify_transaction_log
from pki import setup_keys_once, load_priv

def run(messages=None, rotate_every=None, tamper_dh=False, corrupt=False,
        replay=False, client_id='client_A', key_name='client_A', replay_id=False):
    state, wire = prepare_server(), []
    with listen(0) as listener:
        thread = Thread(target=serve, args=(listener, *state, rotate_every, tamper_dh, wire))
        thread.start()
        try:
            client_main(HOST, listener.getsockname()[1], messages or [DEFAULT_TX],
                        client_id, key_name, rotate_every, corrupt, replay, replay_id)
        finally:
            thread.join(timeout=25)
    return wire

def wire_demo():
    packet = run()[0]
    say('Raw bytes of the transaction as seen on the network:')
    for i in range(0, min(96, len(packet)), 16):
        chunk = packet[i:i+16]
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        say(f'{i:04x}  {chunk.hex(" "):47}  {text}')
    say(f'... ({len(packet)} bytes in total)')
    for word in (b'TRANSFER', b'9876'):
        say(f'Contains the text {word.decode()!r}? {word in packet}')

def badsigner():
    say('--- Unknown signatory ---')
    run(client_id='mallory', key_name='mallory')
    say('--- Impersonation ---')
    run(key_name='mallory')

def twice():
    for i in range(1, 3):
        run()
        say(f'=== Run {i} finished ===')

def verifylog():
    setup_keys_once()
    return verify_transaction_log(load_priv('server').public_key())

def banner():
    say(f'''Cryptographic suite in use:
    Encryption     : AES-256-GCM, 96-bit random nonce
    Key exchange   : ephemeral Diffie-Hellman, {DH_PARAMS.parameter_numbers().p.bit_length()}-bit group (ffdhe2048)
    Key derivation : HKDF-SHA256
    Signatures     : RSA-2048 with PSS padding and SHA-256
    Hashing        : SHA-256
    PKI            : CA-signed X.509 server certificate
    Key storage    : encrypted PKCS#8 private keys''')

SCENARIOS = {
    'normal': run, 'mitm': lambda: run(tamper_dh=True),
    'badsigner': badsigner, 'tamperct': lambda: run(corrupt=True),
    'wire': wire_demo, 'twice': twice,
    'rotate': lambda: run([f'TRANSFER {100+25*i} USD TO ACCOUNT {9000+i}' for i in range(12)], rotate_every=5),
    'logdemo': lambda: run([f'TRANSFER {a} USD TO ACCOUNT {b}' for a,b in [(500,9876),(120,4410),(750,2201),(90,7783),(300,5512)]]),
    'replay': lambda: run(replay=True), 'replayid': lambda: run(replay_id=True),
    'scan': scan_cryptography_version, 'verifylog': verifylog, 'banner': banner,
}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scenario', nargs='?', default='normal', choices=SCENARIOS)
    result = SCENARIOS[parser.parse_args().scenario]()
    if result is False:
        raise SystemExit(1)
