FROM debian:trixie-slim AS bssl
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build git ca-certificates perl golang-go libbrotli-dev
ARG BORINGSSL_COMMIT=3ee9d4fa365890a2d180ee809764895c8e4f007f
RUN git init -q /bssl && cd /bssl && \
    git fetch -q --depth 1 https://boringssl.googlesource.com/boringssl $BORINGSSL_COMMIT && \
    git checkout -q FETCH_HEAD
RUN cmake -S /bssl -B /bssl/build -G Ninja -DCMAKE_BUILD_TYPE=Release && ninja -C /bssl/build ssl crypto

FROM bssl AS build
COPY bsslserve.c /src/
RUN cc -O2 -c -o /src/bsslserve.o -I/bssl/include /src/bsslserve.c && \
    c++ -o /bsslserve /src/bsslserve.o /bssl/build/libssl.a /bssl/build/libcrypto.a -lbrotlienc -lpthread

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends libbrotli1 && rm -rf /var/lib/apt/lists/*
COPY --from=build /bsslserve /usr/local/bin/bsslserve
ENTRYPOINT ["bsslserve"]
