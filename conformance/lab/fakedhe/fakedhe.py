"""Fake TLS 1.2 server: answers one ClientHello with DHE_RSA_WITH_AES_128_GCM_SHA256
and a signed ServerKeyExchange carrying a DH prime of the requested size, then
prints the alert the client sends back. Usage: fakedhe.py <bits> <port>"""
import os, socket, struct, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

bits, port = int(sys.argv[1]), int(sys.argv[2])
key = serialization.load_pem_private_key(open("/certs/server.key", "rb").read(), None)
cert = x509.load_pem_x509_certificate(open("/certs/server.pem", "rb").read()).public_bytes(serialization.Encoding.DER)

# An odd number of exactly `bits` bits; the client must reject it on size
# before caring whether it is prime.
p = int.from_bytes(os.urandom((bits + 7) // 8), "big") | (1 << (bits - 1)) | 1
p &= (1 << bits) - 1
pb = p.to_bytes((bits + 7) // 8, "big")


def rec(typ, body):
    return struct.pack(">BHH", typ, 0x0303, len(body)) + body


def hs(typ, body):
    return struct.pack(">B", typ) + len(body).to_bytes(3, "big") + body


def vec16(b):
    return struct.pack(">H", len(b)) + b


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


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", port))
s.listen(4)
print("listening", flush=True)
while True:
    c, _ = s.accept()
    typ, ch = read_record(c)
    client_random = ch[6:38]
    server_random = os.urandom(32)
    exts = struct.pack(">HH", 0xff01, 1) + b"\x00"
    sh = struct.pack(">H", 0x0303) + server_random + b"\x00" + struct.pack(">HB", 0x009e, 0) + vec16(exts)
    params = vec16(pb) + vec16(b"\x02") + vec16((pow(2, 12345, p)).to_bytes(len(pb), "big"))
    sig = key.sign(client_random + server_random + params, padding.PKCS1v15(), hashes.SHA256())
    skx = params + struct.pack(">H", 0x0401) + vec16(sig)
    certs = (len(cert).to_bytes(3, "big") + cert)
    flight = hs(2, sh) + hs(11, len(certs).to_bytes(3, "big") + certs) + hs(12, skx) + hs(14, b"")
    c.sendall(rec(22, flight))
    typ, body = read_record(c)
    if typ == 21:
        print(f"{bits}-bit p: client alert level={body[0]} description={body[1]}", flush=True)
    else:
        print(f"{bits}-bit p: client sent record type {typ}", flush=True)
    c.close()
