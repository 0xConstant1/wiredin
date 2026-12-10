# A plain OpenSSL client on the OpenSSL of the linuxserver.io images' Alpine.
FROM alpine:3.24 AS build
RUN apk add --no-cache build-base openssl-dev
COPY client.c /src/
RUN cc -O2 -Wall -o /client /src/client.c -lssl -lcrypto

FROM alpine:3.24
RUN apk upgrade --no-cache
COPY --from=build /client /client
COPY run.sh /run.sh
ENTRYPOINT ["sh", "/run.sh"]
