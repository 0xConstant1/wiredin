# Alpine's own Python on its OpenSSL, as SABnzbd's linuxserver.io image.
FROM alpine:3.24
RUN apk add -U --upgrade --no-cache curl openssl python3
COPY client.py run.sh /
ENTRYPOINT ["sh", "/run.sh"]
