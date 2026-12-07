"""TCP message framing and console output."""
from threading import Lock

HOST, PORT = "127.0.0.1", 65432
MAX_FRAME = 1024 * 1024
_lock = Lock()

def say(text):
    with _lock:
        print(text, flush=True)

def send_msg(sock, data):
    if len(data) > MAX_FRAME:
        raise ValueError("Message too large")
    sock.sendall(len(data).to_bytes(4, "big") + data)

def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data.extend(chunk)
    return bytes(data)

def recv_msg(sock):
    size = int.from_bytes(recv_exact(sock, 4), "big")
    if size > MAX_FRAME:
        raise ValueError("Message too large")
    return recv_exact(sock, size)
