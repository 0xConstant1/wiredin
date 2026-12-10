# Self-contained for linux-musl-x64 on Alpine's OpenSSL, as the Servarr apps
# ship and linuxserver.io runs them: SDK from the app's global.json, Alpine
# from the image's base.
ARG SDK=10.0.404-alpine3.24
FROM mcr.microsoft.com/dotnet/sdk:${SDK} AS build
ARG TFM=net10.0
WORKDIR /src
COPY lab.csproj Program.cs ./
RUN sed -i "s|<TargetFramework>[^<]*<|<TargetFramework>${TFM}<|" lab.csproj && \
    dotnet publish -c Release -r linux-musl-x64 --self-contained -o /app

FROM alpine:3.24
RUN apk add -U --upgrade --no-cache ca-certificates icu-libs krb5-libs libgcc libstdc++
COPY --from=build /app /app
COPY run.sh /run.sh
ENTRYPOINT ["sh", "/run.sh"]
