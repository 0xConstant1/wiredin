"""TLS probes nginx can't run:

8460 post-handshake auth: after the request, the server asks for a client
     certificate (TLS 1.3). A client that advertised post_handshake_auth
     (SABnzbd's Python does) must answer; Go errors on the message.
8461 renegotiation: TLS 1.2 server sends HelloRequest before answering.
     OpenSSL and Java renegotiate; Go refuses (RenegotiateNever). Both
     ClientHellos are recorded (OpenSSL's message callback sees them in the
     clear), to compare the renegotiation hello with the first one.
8466 renegotiation interleaved: after the request, HelloRequest and the
     response headers go out together; the body follows the renegotiation.
8467 renegotiation EOF: HelloRequest, then the socket closes as soon as the
     client sends anything.
8463 session resumption: TLS 1.2/1.3, issues tickets and records every
     ClientHello, so a client's second connection shows how it resumes (or
     that it doesn't).
8462 HelloRetryRequest with a cookie, handcrafted (no TLS library sends a
     cookie over TCP unprompted): the server answers the first ClientHello
     with an HRR asking for a P-384 key share plus a 32-byte cookie, records
     the second ClientHello's extension order, and hangs up. RFC 8446 says
     CH2 is CH1 plus the cookie; OpenSSL/JSSE put it in a fixed place, uTLS at
     a random index. Fingerprint only, so every client "fails".
"""
import hashlib
import json
import re
import select
import socket
import ssl
import threading
import time

from OpenSSL import SSL
from OpenSSL._util import ffi as _ffi, lib as _lib

CERT, KEY, CA = "/certs/server.pem", "/certs/server.key", "/certs/ca.pem"
LOG = open("/logs/pyprobe.jsonl", "a")
LOCK = threading.Lock()
RSS = b'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>lab</title></channel></rss>'
CAPS = (b'<?xml version="1.0" encoding="UTF-8"?><caps><server title="lab"/><limits max="100" default="100"/>'
        b'<searching><search available="yes" supportedParams="q"/><tv-search available="yes" supportedParams="q,season,ep"/>'
        b'<movie-search available="yes" supportedParams="q,imdbid"/></searching><categories>'
        b'<category id="2000" name="Movies"/><category id="5000" name="TV"/></categories></caps>')


def response(head):
    body = CAPS if b"t=caps" in head.split(b"\r\n")[0] else RSS
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nConnection: close\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n\r\n" + body)


def client_name(addr):
    try:
        return socket.gethostbyaddr(addr[0])[0]
    except OSError:
        return addr[0]


def log(rec):
    with LOCK:
        LOG.write(json.dumps(rec) + "\n")
        LOG.flush()
    print(json.dumps(rec), flush=True)


def user_agent(head):
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"user-agent:"):
            return line[11:].strip().decode(errors="replace")
    return ""


def serve_forever(port, handler):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(64)
    while True:
        sock, addr = ls.accept()
        threading.Thread(target=handler, args=(sock, addr), daemon=True).start()


# ---- 8460 post-handshake auth ----
pha_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
pha_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
pha_ctx.load_cert_chain(CERT, KEY)
pha_ctx.load_verify_locations(CA)
pha_ctx.verify_mode = ssl.CERT_OPTIONAL
pha_ctx.post_handshake_auth = True
pha_ctx.set_alpn_protocols(["http/1.1"])


def pha(sock, addr):
    rec = {"probe": "post-handshake-auth", "port": 8460, "client": client_name(addr), "t": time.time()}
    try:
        sock.settimeout(10)
        s = pha_ctx.wrap_socket(sock, server_side=True)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(4096)
            if not chunk:
                break
            head += chunk
        rec["ua"] = user_agent(head)
        try:
            s.verify_client_post_handshake()
            rec["requested"] = True
        except ssl.SSLError as e:
            rec["requested"] = False
            rec["why_not"] = str(e)
        s.sendall(response(head))  # the CertificateRequest goes out first
        s.settimeout(5)
        try:
            data = s.recv(1024)
            rec["after"] = "client answered and closed cleanly" if not data else "client sent data"
        except ssl.SSLError as e:
            rec["after"] = "TLS error: " + str(e)
        except (socket.timeout, TimeoutError):
            rec["after"] = "timeout"
        except OSError as e:
            rec["after"] = "socket error: " + str(e)
    except Exception as e:  # noqa: BLE001
        rec["error"] = repr(e)
    finally:
        sock.close()
        log(rec)


# ---- 8461 renegotiation ----
reneg_ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
reneg_ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
reneg_ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
reneg_ctx.use_certificate_chain_file(CERT)
reneg_ctx.use_privatekey_file(KEY)

# Received ClientHello bodies per SSL*, from OpenSSL's message callback.
RENEG_HELLOS = {}
RENEG_SERVER_SIDS = {}  # session ids in our ServerHellos


@_ffi.callback("void(int, int, int, const void *, size_t, SSL *, void *)")
def _msg_cb(write_p, version, content_type, buf, n, ssl_ptr, arg):
    if write_p == 0 and content_type == 22 and n >= 4:
        data = bytes(_ffi.buffer(buf, n))
        if data[0] == 1:
            RENEG_HELLOS.setdefault(int(_ffi.cast("uintptr_t", ssl_ptr)), []).append(data[4:])
    if write_p == 1 and content_type == 22 and n >= 39:
        data = bytes(_ffi.buffer(buf, n))
        if data[0] == 2:
            RENEG_SERVER_SIDS.setdefault(int(_ffi.cast("uintptr_t", ssl_ptr)), []).append(data[39:39 + data[38]].hex())


_lib.SSL_CTX_set_msg_callback(reneg_ctx._context, _msg_cb)


def ext_body(body, want):
    p = 2 + 32
    p += 1 + body[p]
    p += 2 + int.from_bytes(body[p:p + 2], "big")
    p += 1 + body[p]
    end = p + 2 + int.from_bytes(body[p:p + 2], "big")
    p += 2
    while p + 4 <= end:
        t, ln = int.from_bytes(body[p:p + 2], "big"), int.from_bytes(body[p + 2:p + 4], "big")
        if t == want:
            return body[p + 4:p + 4 + ln]
        p += 4 + ln
    return None


def u16list(b):
    return ["GREASE" if grease(v) else f"{v:#06x}" for v in (int.from_bytes(b[i:i + 2], "big") for i in range(2, len(b), 2))] if b else []


def hello_summary(body):
    sid, suites = hello_fields(body)
    groups = ext_body(body, 10)
    return {"version": f"{int.from_bytes(body[:2], 'big'):#06x}", "len": len(body),
            "suites": ["GREASE" if grease(c) else f"{c:#06x}" for c in suites],
            "exts": ext_types(body),
            "groups": u16list(groups), "sigalgs": u16list(ext_body(body, 13)), "sid_len": len(sid),
            "ext_lens": {e: len(ext_body(body, int(e, 16)) or b"") for e in ext_types(body) if e != "GREASE"},
            "sid": sid.hex(), "sid_is_sha256_ticket": bool(ext_body(body, 35)) and sid == hashlib.sha256(ext_body(body, 35)).digest()}


def drive(sock, fn, timeout):
    end = time.time() + timeout
    while True:
        try:
            return fn()
        except SSL.WantReadError:
            left = end - time.time()
            if left <= 0:
                raise TimeoutError
            select.select([sock], [], [], left)
        except SSL.WantWriteError:
            if time.time() > end:
                raise TimeoutError
            select.select([], [sock], [], 1)


def reneg(sock, addr):
    rec = {"probe": "renegotiation", "port": 8461, "client": client_name(addr), "t": time.time()}
    sock.setblocking(False)
    conn = SSL.Connection(reneg_ctx, sock)
    conn.set_accept_state()
    key = int(_ffi.cast("uintptr_t", conn._ssl))
    try:
        drive(sock, conn.do_handshake, 10)
        head = b""
        while b"\r\n\r\n" not in head:
            head += drive(sock, lambda: conn.recv(4096), 10)
        rec["ua"] = user_agent(head)
        # Twice: the uTLS profiles carry RenegotiateOnceAsClient, OpenSSL and
        # Java allow any number.
        rec["reneg"] = []
        # /?n=N overrides the count (debugging).
        m = re.search(rb"[?&]n=(\d)", head.split(b"\r\n")[0])
        for _ in range(int(m.group(1)) if m else 2):
            conn.renegotiate()
            drive(sock, conn.do_handshake, 5)  # sends HelloRequest
            # The client's new ClientHello is only processed inside a read.
            end = time.time() + 5
            outcome = "client renegotiated"
            while conn.renegotiate_pending():
                if time.time() > end:
                    outcome = "client ignored HelloRequest"
                    break
                try:
                    conn.recv(1)
                except SSL.WantReadError:
                    # Poll: the handshake can finish inside this recv with no
                    # further bytes coming from the client.
                    select.select([sock], [], [], 0.05)
                except SSL.Error as e:
                    outcome = "client refused: " + repr(e)
                    break
            rec["reneg"].append(outcome)
            if outcome != "client renegotiated":
                break
        rec["renegotiations"] = conn.total_renegotiations()
        try:
            drive(sock, lambda: conn.sendall(response(head)), 5)
            rec["response"] = "sent"
        except Exception as e:  # noqa: BLE001
            rec["response"] = "not sent: " + repr(e)
    except Exception as e:  # noqa: BLE001
        rec["error"] = repr(e)
    finally:
        sock.close()
        rec["hellos"] = [hello_summary(b) for b in RENEG_HELLOS.pop(key, [])]
        rec["server_sids"] = RENEG_SERVER_SIDS.pop(key, [])
        log(rec)


# ---- 8466 renegotiation interleaved with the response, 8467 EOF after HelloRequest ----
def reneg_once(conn, sock, end):
    while conn.renegotiate_pending():
        if time.time() > end:
            return "client ignored HelloRequest"
        try:
            conn.recv(1)
        except SSL.WantReadError:
            select.select([sock], [], [], 0.05)
        except SSL.ZeroReturnError:
            return "client sent close_notify"
        except SSL.Error as e:
            return "client refused: " + repr(e)
    return "client renegotiated"


def reneg_interleave(sock, addr):
    rec = {"probe": "reneg-interleave", "port": 8466, "client": client_name(addr), "t": time.time()}
    sock.setblocking(False)
    conn = SSL.Connection(reneg_ctx, sock)
    conn.set_accept_state()
    key = int(_ffi.cast("uintptr_t", conn._ssl))
    try:
        drive(sock, conn.do_handshake, 10)
        head = b""
        while b"\r\n\r\n" not in head:
            head += drive(sock, lambda: conn.recv(4096), 10)
        rec["ua"] = user_agent(head)
        resp = response(head)
        cut = resp.index(b"\r\n\r\n") + 4
        conn.renegotiate()
        drive(sock, conn.do_handshake, 5)  # HelloRequest
        drive(sock, lambda: conn.sendall(resp[:cut]), 5)  # headers right behind it
        rec["reneg"] = reneg_once(conn, sock, time.time() + 5)
        try:
            drive(sock, lambda: conn.sendall(resp[cut:]), 5)
            rec["body"] = "sent"
        except Exception as e:  # noqa: BLE001
            rec["body"] = "not sent: " + repr(e)
    except Exception as e:  # noqa: BLE001
        rec["error"] = repr(e)
    finally:
        sock.close()
        RENEG_HELLOS.pop(key, None)
        RENEG_SERVER_SIDS.pop(key, None)
        log(rec)


def reneg_eof(sock, addr):
    rec = {"probe": "reneg-eof", "port": 8467, "client": client_name(addr), "t": time.time()}
    sock.setblocking(False)
    conn = SSL.Connection(reneg_ctx, sock)
    conn.set_accept_state()
    key = int(_ffi.cast("uintptr_t", conn._ssl))
    try:
        drive(sock, conn.do_handshake, 10)
        head = b""
        while b"\r\n\r\n" not in head:
            head += drive(sock, lambda: conn.recv(4096), 10)
        rec["ua"] = user_agent(head)
        conn.renegotiate()
        drive(sock, conn.do_handshake, 5)  # HelloRequest
        r, _, _ = select.select([sock], [], [], 5)
        rec["client"] = "readable" if r else "silent"
    except Exception as e:  # noqa: BLE001
        rec["error"] = repr(e)
    finally:
        sock.close()
        RENEG_HELLOS.pop(key, None)
        RENEG_SERVER_SIDS.pop(key, None)
        log(rec)


# ---- 8463 session resumption ----
resume_ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
resume_ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
resume_ctx.use_certificate_chain_file(CERT)
resume_ctx.use_privatekey_file(KEY)
_lib.SSL_CTX_set_msg_callback(resume_ctx._context, _msg_cb)


def resume(sock, addr):
    rec = {"probe": "resumption", "port": 8463, "client": client_name(addr), "t": time.time()}
    sock.setblocking(False)
    conn = SSL.Connection(resume_ctx, sock)
    conn.set_accept_state()
    key = int(_ffi.cast("uintptr_t", conn._ssl))
    try:
        drive(sock, conn.do_handshake, 10)
        rec["version"] = conn.get_protocol_version_name()
        rec["resumed"] = bool(_lib.SSL_session_reused(conn._ssl))
        head = b""
        while b"\r\n\r\n" not in head:
            head += drive(sock, lambda: conn.recv(4096), 10)
        rec["ua"] = user_agent(head)
        drive(sock, lambda: conn.sendall(response(head)), 5)
        # Let the client read the response (and the tickets) before closing.
        end = time.time() + 2
        while time.time() < end:
            try:
                if not conn.recv(4096):
                    break
            except SSL.WantReadError:
                select.select([sock], [], [], 0.05)
            except SSL.Error:
                break
    except Exception as e:  # noqa: BLE001
        rec["error"] = repr(e)
    finally:
        sock.close()
        rec["hellos"] = [hello_summary(b) for b in RENEG_HELLOS.pop(key, [])]
        RENEG_SERVER_SIDS.pop(key, None)
        log(rec)


# ---- 8462 stateless HRR with cookie, recorded ----
def grease(t):
    return (t & 0x0F0F) == 0x0A0A and (t >> 8) == (t & 0xFF)


def sni(body):
    p = 2 + 32
    p += 1 + body[p]
    p += 2 + int.from_bytes(body[p:p + 2], "big")
    p += 1 + body[p]
    end = p + 2 + int.from_bytes(body[p:p + 2], "big")
    p += 2
    while p + 4 <= end:
        t, ln = int.from_bytes(body[p:p + 2], "big"), int.from_bytes(body[p + 2:p + 4], "big")
        if t == 0:
            return body[p + 9:p + 4 + ln].decode(errors="replace")
        p += 4 + ln
    return ""


def ext_types(body):
    p = 2 + 32
    p += 1 + body[p]
    p += 2 + int.from_bytes(body[p:p + 2], "big")
    p += 1 + body[p]
    end = p + 2 + int.from_bytes(body[p:p + 2], "big")
    p += 2
    out = []
    while p + 4 <= end:
        t = int.from_bytes(body[p:p + 2], "big")
        out.append("GREASE" if grease(t) else f"{t:#06x}")
        p += 4 + int.from_bytes(body[p + 2:p + 4], "big")
    return out


HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def hello_fields(body):
    p = 2 + 32
    sid = body[p + 1:p + 1 + body[p]]
    p += 1 + body[p]
    n = int.from_bytes(body[p:p + 2], "big")
    suites = [int.from_bytes(body[i:i + 2], "big") for i in range(p + 2, p + 2 + n, 2)]
    return sid, suites


def read_hellos(sock, want, buf):
    """Reads until `want` ClientHellos are buffered; returns their bodies."""
    while True:
        hs, i = b"", 0
        while i + 5 <= len(buf):
            ln = int.from_bytes(buf[i + 3:i + 5], "big")
            if i + 5 + ln > len(buf):
                break
            if buf[i] == 0x16:
                hs += buf[i + 5:i + 5 + ln]
            i += 5 + ln
        bodies, j = [], 0
        while j + 4 <= len(hs):
            ln = int.from_bytes(hs[j + 1:j + 4], "big")
            if j + 4 + ln > len(hs):
                break
            if hs[j] == 1:
                bodies.append(hs[j + 4:j + 4 + ln])
            j += 4 + ln
        if len(bodies) >= want:
            return bodies
        d = sock.recv(65536)
        if not d:
            return bodies
        buf.extend(d)


def cookie(sock, addr):
    rec = {"probe": "hrr-cookie", "port": 8462, "client": client_name(addr), "t": time.time()}
    buf = bytearray()
    try:
        sock.settimeout(8)
        ch1 = read_hellos(sock, 1, buf)[0]
        sid, suites = hello_fields(ch1)
        suite = next((c for c in (0x1301, 0x1302, 0x1303) if c in suites), 0x1301)
        ck = bytes(range(32))
        exts = (b"\x00+\x00\x02\x03\x04"                     # supported_versions: TLS 1.3
                + b"\x003\x00\x02\x00\x18"                   # key_share: send secp384r1
                + b"\x00," + (len(ck) + 2).to_bytes(2, "big") + len(ck).to_bytes(2, "big") + ck)
        body = (b"\x03\x03" + HRR_RANDOM + bytes([len(sid)]) + sid + suite.to_bytes(2, "big") + b"\x00"
                + len(exts).to_bytes(2, "big") + exts)
        msg = b"\x02" + len(body).to_bytes(3, "big") + body
        sock.sendall(b"\x16\x03\x03" + len(msg).to_bytes(2, "big") + msg
                     + (b"\x14\x03\x03\x00\x01\x01" if sid else b""))   # compat CCS, as OpenSSL does
        bodies = read_hellos(sock, 2, buf)
    except Exception as e:  # noqa: BLE001
        rec["error"] = repr(e)
        bodies = read_hellos(socket.socket(), 0, buf) if buf else []
    finally:
        sock.close()
    hellos = [ext_types(b) for b in bodies]
    rec["sni"] = sni(bodies[0]) if bodies else ""
    rec["hellos"] = hellos
    rec["lens"] = [len(b) for b in bodies]  # handshake body lengths
    if len(hellos) >= 2:
        rec["cookie_index"] = hellos[1].index("0x002c") if "0x002c" in hellos[1] else None
        rec["ch2_minus_cookie_equals_ch1"] = [e for e in hellos[1] if e != "0x002c"] == hellos[0]
    log(rec)


if __name__ == "__main__":
    for port, fn in ((8460, pha), (8461, reneg), (8462, cookie), (8463, resume), (8466, reneg_interleave), (8467, reneg_eof)):
        threading.Thread(target=serve_forever, args=(port, fn), daemon=True).start()
    print("pyprobe listening on 8460-8463 8466 8467", flush=True)
    while True:
        time.sleep(3600)
