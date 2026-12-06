# Chrome for Testing 158 (the version the Chrome preset was captured from)
# and its chromedriver, under Selenium, headless.
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      curl unzip libnss3-tools libnss3 libatk-bridge2.0-0 libatk1.0-0 libcups2 libdrm2 libgbm1 libgtk-3-0 \
      libasound2 libxcomposite1 libxdamage1 libxfixes3 libxkbcommon0 libxrandr2 libpango-1.0-0 libcairo2 fonts-liberation \
    && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir selenium==4.38.0
ARG MAJOR=158
RUN V=$(curl -fsSL https://googlechromelabs.github.io/chrome-for-testing/known-good-versions.json \
      | python -c "import json,sys; print([v['version'] for v in json.load(sys.stdin)['versions'] if v['version'].split('.')[0]=='$MAJOR'][-1])") \
    && echo "Chrome for Testing $V" \
    && B=https://storage.googleapis.com/chrome-for-testing-public/$V/linux64 \
    && curl -fsSL -o /tmp/c.zip $B/chrome-linux64.zip && curl -fsSL -o /tmp/d.zip $B/chromedriver-linux64.zip \
    && unzip -q /tmp/c.zip -d /opt && unzip -q /tmp/d.zip -d /opt \
    && mv /opt/chrome-linux64 /opt/chrome && mv /opt/chromedriver-linux64 /opt/chromedriver && rm /tmp/*.zip
COPY drive.py run.sh /
ENTRYPOINT ["sh", "/run.sh"]
