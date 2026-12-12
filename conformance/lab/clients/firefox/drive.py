"""drive.py <firefox|chrome> <profile dir|-> <tag> <url>...: one headless
session that visits each URL in order, ignoring page errors, then quits.
Prints one JSON line per URL.

With LAB_HTTP=1 it loads /lab/page from the first URL's origin instead, which
httpprobe answers on a connection of its own, and fetch()es each URL from
that page in turn, reading each body to its end, as a page calling its own
API does. post: URLs POST 1 KiB as application/octet-stream. LAB_HTTP=nav
navigates to each GET URL instead, as typing it in the address bar does.
LAB_HTTP=idle fetches as LAB_HTTP=1 does, then keeps the session open for
LAB_SLEEP seconds, so its connections sit idle."""
import json
import os
import sys
import time

from selenium import webdriver
from selenium.common.exceptions import WebDriverException

_FETCH = """
const urls = arguments[0], done = arguments[arguments.length - 1];
(async () => {
  const out = [];
  for (const u of urls) {
    const post = u.startsWith("post:");
    const init = post ? {method: "POST", headers: {"content-type": "application/octet-stream"},
                         body: new Uint8Array(1024)} : {};
    try {
      const r = await fetch(post ? u.slice(5) : u, init);
      const n = (await r.arrayBuffer()).byteLength;
      out.push({url: u, ok: true, status: r.status, len: n});
    } catch (e) {
      out.push({url: u, ok: false, error: String(e)});
    }
  }
  done(out);
})();
"""

browser, prof, tag, urls = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
mode = os.environ.get("LAB_HTTP", "")
if browser == "firefox":
    from selenium.webdriver.firefox.service import Service
    o = webdriver.FirefoxOptions()
    o.add_argument("-headless")
    o.binary_location = "/opt/firefox/firefox"
    o.add_argument("-profile")
    o.add_argument(prof)
    d = webdriver.Firefox(options=o, service=Service("/usr/local/bin/geckodriver"))
else:
    from selenium.webdriver.chrome.service import Service
    o = webdriver.ChromeOptions()
    o.binary_location = "/opt/chrome/chrome"
    for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--no-first-run",
              "--disable-background-networking", "--disable-component-update"):
        o.add_argument(a)
    d = webdriver.Chrome(options=o, service=Service("/opt/chromedriver/chromedriver"))
d.set_page_load_timeout(20)
d.set_script_timeout(60)


def visit(u):
    rec = {"client": browser, "test": tag, "url": u}
    try:
        d.get(u)
        rec["ok"] = True
        rec["title"] = d.title
    except WebDriverException as e:
        rec["ok"] = False
        rec["error"] = str(e).splitlines()[0]
    print(json.dumps(rec), flush=True)


try:
    if mode in ("1", "idle"):
        first = urls[0].removeprefix("post:")
        origin = first[:first.index("/", len("https://"))]
        # Chrome now and then shows an error page for the first load.
        for _ in range(3):
            visit(origin + "/lab/page")
            if d.title == "lab":
                break
        try:
            recs = d.execute_async_script(_FETCH, urls)
        except WebDriverException as e:
            recs = [{"url": u, "ok": False, "error": str(e).splitlines()[0]} for u in urls]
        for r in recs:
            print(json.dumps({"client": browser, "test": tag, **r}), flush=True)
        if mode == "idle":
            time.sleep(int(os.environ.get("LAB_SLEEP", "0")))
    else:
        for u in urls:
            if not (mode == "nav" and u.startswith("post:")):
                visit(u)
finally:
    d.quit()
