# The wiredin presets as the local checkout builds them.
FROM golang:1.27.4-alpine AS build
COPY --from=wiredinsrc . /wiredin
WORKDIR /src
COPY go.mod go.sum *.go ./
COPY hellos ./hellos
RUN go mod edit -replace=github.com/0xConstant1/wiredin=/wiredin && CGO_ENABLED=0 go build -o /wiredinclient .

FROM alpine:3.22
COPY --from=build /wiredinclient /usr/local/bin/
COPY run.sh /run.sh
ENTRYPOINT ["sh", "/run.sh"]
