# OkHttp 4.11 compiled by native-image, as NZBHydra2 ships its core: the
# GraalVM release its buildNative workflow sets up (25.1, JDK 25.0.3), on the
# Ubuntu its linuxserver.io image runs. reflect.json is the constructor Kotlin
# looks up when OkHttp gives a request up (addSuppressed); without it the
# client dies there.
FROM ubuntu:24.04 AS build
ARG GRAAL=graal-25.1.3
ARG TGZ=graalvm-community-jdk-25i1-25.0.3_linux-x64_bin.tar.gz
ARG SHA=e9cd1637be853e105f8b09125b4b19fbce385696465d782cbca8bb80e1df8f0d
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev zlib1g-dev && \
    curl -fsSL -o /tmp/graal.tgz https://github.com/graalvm/graalvm-ce-builds/releases/download/$GRAAL/$TGZ && \
    echo "$SHA  /tmp/graal.tgz" | sha256sum -c - && \
    mkdir /graal && tar xzf /tmp/graal.tgz -C /graal --strip-components=1 && rm /tmp/graal.tgz
WORKDIR /app
RUN M=https://repo1.maven.org/maven2 && \
    for j in com/squareup/okhttp3/okhttp/4.11.0/okhttp-4.11.0.jar \
             com/squareup/okio/okio-jvm/3.2.0/okio-jvm-3.2.0.jar \
             org/jetbrains/kotlin/kotlin-stdlib/1.8.21/kotlin-stdlib-1.8.21.jar \
             org/jetbrains/kotlin/kotlin-stdlib-common/1.8.21/kotlin-stdlib-common-1.8.21.jar \
             org/jetbrains/kotlin/kotlin-stdlib-jdk8/1.8.21/kotlin-stdlib-jdk8-1.8.21.jar \
             org/jetbrains/kotlin/kotlin-stdlib-jdk7/1.8.21/kotlin-stdlib-jdk7-1.8.21.jar; do \
      curl -fsSLO $M/$j || exit 1; done
COPY Client.java reflect.json ./
RUN /graal/bin/javac -cp '*' Client.java && \
    /graal/bin/native-image -cp '.:*' -H:ReflectionConfigurationFiles=reflect.json --no-fallback -H:+StaticExecutableWithDynamicLibC -march=compatibility -o client Client

FROM ubuntu:24.04
COPY --from=build /app/client /app/client
COPY run.sh /app/run.sh
ENTRYPOINT ["sh", "/app/run.sh"]
