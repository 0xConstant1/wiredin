# NZBGet's TLS calls on the OpenSSL of its linuxserver.io image's Alpine.
FROM alpine:3.24 AS build
RUN apk add --no-cache build-base openssl-dev
COPY client.c /src/
RUN cc -O2 -Wall -o /client /src/client.c -lssl -lcrypto

FROM alpine:3.24
COPY --from=build /client /client
COPY run.sh /run.sh
ENTRYPOINT ["sh", "/run.sh"]
