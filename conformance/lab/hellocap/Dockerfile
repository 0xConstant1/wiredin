# cmd/hellocap -serve as the local checkout builds it.
FROM golang:1.27.4-alpine AS build
COPY --from=wiredinsrc . /wiredin
WORKDIR /wiredin
RUN CGO_ENABLED=0 go build -o /hellocap ./cmd/hellocap

FROM alpine:3.24
COPY --from=build /hellocap /usr/local/bin/
ENTRYPOINT ["hellocap", "-serve", "/out", "-ca-cert", "/certs/ca.pem", "-ca-key", "/certs/ca.key", "-addr", ":8443"]
