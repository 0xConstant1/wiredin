FROM python:3.13-alpine
RUN apk add --no-cache curl openssl
COPY client.py run.sh /
ENTRYPOINT ["sh", "/run.sh"]
