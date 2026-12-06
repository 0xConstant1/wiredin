# Python urllib on OpenSSL: the stack SABnzbd runs on. client.py TAG SLEEP URL...
import json, sys, time, urllib.request
tag, sleep, urls = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
for url in urls:
    o = {"client": "python", "test": tag, "url": url}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"lab/python/{tag}"})
        # No context: http.client then builds its own (ALPN http/1.1 and
        # post-handshake auth on), as SABnzbd does. Trust comes from SSL_CERT_FILE.
        with urllib.request.urlopen(req, timeout=20) as r:
            r.read(); o.update(ok=True, proto="http/1.1", status=r.status)
    except Exception as e:
        o.update(ok=False, error=repr(e))
    print(json.dumps(o), flush=True)
time.sleep(sleep)
