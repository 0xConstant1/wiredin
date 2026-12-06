"""Raw servers that end the handshake early, to see how a client reports it.

8468 tls12-closenotify: a TLS 1.2 ServerHello, then a close_notify alert;
     holds the socket 2 s, then closes.
8469 tls13-eof-after-sh: a TLS 1.3 ServerHello with a random X25519 share,
     then a ChangeCipherSpec, then FIN.
Prints what the client sends back. Usage: fakeeof.py <port>"""
import os, socket, struct, sys, threading, time

port = int(sys.argv[1])


def rec(typ, body):
    return struct.pack(">BHH", typ, 0x0303, len(body)) + body


def hs(typ, body):
    return struct.pack(">B", typ) + len(body).to_bytes(3, "big") + body


def read_record(c):
    h = b""
    while len(h) < 5:
        d = c.recv(5 - len(h))
        if not d:
            return None, None
        h += d
    n = struct.unpack(">H", h[3:5])[0]
    body = b""
    while len(body) < n:
        d = c.recv(n - len(body))
        if not d:
            break
        body += d
    return h[0], body


def hello(c):
    """Returns the ClientHello body, reading as many records as it spans."""
    msg = b""
    while len(msg) < 4 or len(msg) < 4 + int.from_bytes(msg[1:4], "big"):
        typ, body = read_record(c)
        if typ != 22:
            return None
        msg += body
    return msg[4:4 + int.from_bytes(msg[1:4], "big")]


def fields(ch):
    p = 2 + 32
    sid = ch[p + 1:p + 1 + ch[p]]
    p += 1 + ch[p]
    n = int.from_bytes(ch[p:p + 2], "big")
    suites = [int.from_bytes(ch[i:i + 2], "big") for i in range(p + 2, p + 2 + n, 2)]
    return sid, suites


def ecdhe(s):
    return (s >> 8) == 0xc0 or s in (0xcca8, 0xcca9)


def server_hello(ch):
    sid, suites = fields(ch)
    if port == 8468:
        suite = 0xc02f if 0xc02f in suites else next((s for s in suites if ecdhe(s)), 0xc02f)
        exts = struct.pack(">HH", 0xff01, 1) + b"\x00"
        sid = b""
    else:
        suite = 0x1301
        exts = struct.pack(">HHH", 43, 2, 0x0304) + struct.pack(">HHHH", 51, 36, 0x001d, 32) + os.urandom(32)
    body = struct.pack(">H", 0x0303) + os.urandom(32) + bytes([len(sid)]) + sid + struct.pack(">HB", suite, 0)
    return hs(2, body + struct.pack(">H", len(exts)) + exts)


def answer(c):
    out = []
    try:
        c.settimeout(5)
        while True:
            typ, body = read_record(c)
            if typ is None:
                out.append("eof")
                break
            out.append(f"alert {body[0]}.{body[1]}" if typ == 21 and len(body) >= 2 else f"record {typ}")
    except (socket.timeout, TimeoutError):
        out.append("timeout")
    except OSError as e:
        out.append("socket error: " + str(e))
    return out


def serve(c):
    try:
        ch = hello(c)
        if ch is None:
            return
        if port == 8468:
            c.sendall(rec(22, server_hello(ch)) + rec(21, b"\x01\x00"))
            got = []
            t = threading.Thread(target=lambda: got.extend(answer(c)))
            t.start()
            time.sleep(2)
            c.shutdown(socket.SHUT_RDWR)
            t.join()
        else:
            c.sendall(rec(22, server_hello(ch)) + rec(20, b"\x01"))
            c.shutdown(socket.SHUT_WR)
            got = answer(c)
        print(f"{port}: client sent {got}", flush=True)
    except Exception as e:  # noqa: BLE001
        print(f"{port}: error {e!r}", flush=True)
    finally:
        c.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(16)
print("listening", port, flush=True)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
