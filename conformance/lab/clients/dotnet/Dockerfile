FROM mcr.microsoft.com/dotnet/sdk:10.0-alpine AS build
WORKDIR /src
COPY lab.csproj Program.cs ./
RUN dotnet publish -c Release -o /app

FROM mcr.microsoft.com/dotnet/runtime:10.0-alpine
RUN apk add --no-cache ca-certificates
COPY --from=build /app /app
COPY run.sh /run.sh
ENTRYPOINT ["sh", "/run.sh"]
