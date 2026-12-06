"""drive.py <firefox|chrome> <profile dir|-> <tag> <url>...: one headless
session that visits each URL in order, ignoring page errors, then quits.
Prints one JSON line per URL."""
import json
import sys

from selenium import webdriver
from selenium.common.exceptions import WebDriverException

browser, prof, tag, urls = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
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
try:
    for u in urls:
        rec = {"client": browser, "test": tag, "url": u}
        try:
            d.get(u)
            rec["ok"] = True
            rec["title"] = d.title
        except WebDriverException as e:
            rec["ok"] = False
            rec["error"] = str(e).splitlines()[0]
        print(json.dumps(rec), flush=True)
finally:
    d.quit()
