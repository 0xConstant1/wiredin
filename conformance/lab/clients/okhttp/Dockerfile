FROM eclipse-temurin:21-jdk-alpine
WORKDIR /app
RUN M=https://repo1.maven.org/maven2 && \
    wget -q $M/com/squareup/okhttp3/okhttp/4.11.0/okhttp-4.11.0.jar \
            $M/com/squareup/okio/okio-jvm/3.2.0/okio-jvm-3.2.0.jar \
            $M/org/jetbrains/kotlin/kotlin-stdlib/1.8.21/kotlin-stdlib-1.8.21.jar \
            $M/org/jetbrains/kotlin/kotlin-stdlib-common/1.8.21/kotlin-stdlib-common-1.8.21.jar \
            $M/org/jetbrains/kotlin/kotlin-stdlib-jdk8/1.8.21/kotlin-stdlib-jdk8-1.8.21.jar \
            $M/org/jetbrains/kotlin/kotlin-stdlib-jdk7/1.8.21/kotlin-stdlib-jdk7-1.8.21.jar
COPY Client.java run.sh ./
RUN javac -cp '*' Client.java
ENTRYPOINT ["sh", "/app/run.sh"]
