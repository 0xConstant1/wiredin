# lab/httpprobe; the build context is the conformance module.
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY transcript ./transcript
COPY lab/httpprobe ./lab/httpprobe
RUN CGO_ENABLED=0 go build -o /httpprobe ./lab/httpprobe

FROM alpine:3.24
COPY --from=build /httpprobe /usr/local/bin/
ENTRYPOINT ["httpprobe", "-out", "/out", "-ca-cert", "/certs/ca.pem", "-ca-key", "/certs/ca.key"]
