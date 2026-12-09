# Google Chrome stable, the build users run (Chrome for Testing sends an
# extra extension, 0x12e0), with the chromedriver Chrome for Testing
# publishes for its version, under Selenium, headless. Google serves only
# the current stable build, so the lab follows it.
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip libnss3-tools \
    && curl -fsSL -o /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb \
    && apt-get install -y --no-install-recommends /tmp/chrome.deb && rm /tmp/chrome.deb \
    && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir selenium==4.38.0
RUN V=$(google-chrome --version | grep -oE '[0-9]+(\.[0-9]+)+') \
    && D=$(curl -fsSL https://googlechromelabs.github.io/chrome-for-testing/known-good-versions.json \
      | python -c "import json,sys; v='$V'; vs=[x['version'] for x in json.load(sys.stdin)['versions']]; print(v if v in vs else [x for x in vs if x.rsplit('.',1)[0]==v.rsplit('.',1)[0]][-1])") \
    && echo "Chrome $V, chromedriver $D" \
    && curl -fsSL -o /tmp/d.zip https://storage.googleapis.com/chrome-for-testing-public/$D/linux64/chromedriver-linux64.zip \
    && unzip -q /tmp/d.zip -d /opt && mv /opt/chromedriver-linux64 /opt/chromedriver && rm /tmp/d.zip \
    && ln -s /opt/google/chrome /opt/chrome
COPY drive.py run.sh /
ENTRYPOINT ["sh", "/run.sh"]
