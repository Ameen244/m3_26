"""Signed SHA-256 hash chain, local anchor and key rotation records."""
import json, hashlib, hmac
from pathlib import Path
from datetime import datetime, timezone
from crypto_utils import sign, verify
from network import say

LOG, ANCHOR, ROTLOG = map(Path, ('transactions.log', 'anchor.txt', 'rotation.log'))
GENESIS = '0' * 64

def records():
    return [json.loads(line) for line in LOG.read_text(encoding='utf-8').splitlines() if line.strip()] if LOG.exists() else []

def load_seen_txids():
    return {entry['payload'].split('|')[1] for entry in records()}

def entry_hash(entry):
    fields = ('index', 'logged_at', 'client_id', 'payload', 'client_sig', 'prev')
    return hashlib.sha256('|'.join(str(entry[f]) for f in fields).encode()).hexdigest()

def verify_transaction_log(server_pub):
    try:
        if not LOG.exists() and not ANCHOR.exists():
            say('[LOG] No existing transaction log to verify.')
            return True
        entries, previous = records(), GENESIS
        for index, entry in enumerate(entries, 1):
            if entry['index'] != index or entry['prev'] != previous:
                raise ValueError(f'Broken sequence/hash link at entry {index}')
            if not hmac.compare_digest(entry_hash(entry), entry['hash']):
                raise ValueError(f'Entry hash mismatch at entry {index}')
            verify(server_pub, bytes.fromhex(entry['server_sig']), entry['hash'].encode())
            previous = entry['hash']
        if not entries or not hmac.compare_digest(ANCHOR.read_text().strip(), previous):
            raise ValueError('Missing or mismatched log/anchor')
        say(f'[LOG] Verification passed: {len(entries)} entries; chain, signatures and anchor are valid.')
        return True
    except Exception as exc:
        say(f'[TAMPERING ALERT] Transaction log verification failed: {exc or type(exc).__name__}')
        return False

def append_log(server_key, client_id, payload, client_sig):
    entries = records()
    entry = dict(index=len(entries)+1, logged_at=datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
                 client_id=client_id, payload=payload, client_sig=client_sig.hex(),
                 prev=entries[-1]['hash'] if entries else GENESIS)
    entry['hash'] = entry_hash(entry)
    entry['server_sig'] = sign(server_key, entry['hash'].encode()).hex()
    with LOG.open('a', encoding='utf-8') as file:
        file.write(json.dumps(entry, sort_keys=True) + '\n')
    ANCHOR.write_text(entry['hash'])
    return entry['index']

def log_rotation(key, number, reason):
    timestamp = datetime.now(timezone.utc).strftime('%H:%M:%S.%f')[:-3]
    fingerprint = hashlib.sha256(key).hexdigest()[:16]
    line = f'rotation #{number} | {timestamp} UTC | reason: {reason} | key fingerprint: {fingerprint} | old key replaced: {"yes" if number > 1 else "n/a"}'
    with ROTLOG.open('a', encoding='utf-8') as file:
        file.write(line + '\n')
    say('[ROTATION] ' + line)
