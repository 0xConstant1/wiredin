FROM python:3.13-alpine
RUN pip install -q cryptography
COPY fakedhe.py fakeeof.py /
# 512 bits: below every client's minimum. 9000 bits: above SunJSSE's 8192, within OpenSSL's 10000.
CMD ["sh", "-c", "python -u /fakedhe.py 512 8464 >> /logs/fakedhe.log & python -u /fakedhe.py 9000 8465 >> /logs/fakedhe.log & python -u /fakeeof.py 8468 >> /logs/fakeeof.log & python -u /fakeeof.py 8469 >> /logs/fakeeof.log & wait"]
