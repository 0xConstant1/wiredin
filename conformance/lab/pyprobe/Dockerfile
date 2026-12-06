FROM python:3.13-alpine
RUN apk add --no-cache openssl && pip install --no-cache-dir pyopenssl
COPY server.py /server.py
CMD ["python", "-u", "/server.py"]
