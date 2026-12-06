# Firefox 161 (the version the Firefox preset was captured from) under
# Selenium, headless.
FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      curl xz-utils bzip2 libnss3-tools libgtk-3-0 libasound2 libdbus-glib-1-2 libx11-xcb1 libxtst6 \
    && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir selenium==4.38.0
ARG FIREFOX=161.0
ARG GECKODRIVER=0.36.0
RUN curl -fsSL https://archive.mozilla.org/pub/firefox/releases/$FIREFOX/linux-x86_64/en-US/firefox-$FIREFOX.tar.xz | tar -xJ -C /opt \
    && curl -fsSL https://github.com/mozilla/geckodriver/releases/download/v$GECKODRIVER/geckodriver-v$GECKODRIVER-linux64.tar.gz | tar -xz -C /usr/local/bin
COPY drive.py run.sh /
ENTRYPOINT ["sh", "/run.sh"]
