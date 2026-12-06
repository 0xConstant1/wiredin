FROM alpine:3.22
RUN apk add --no-cache tcpdump ethtool
COPY capture.sh /capture.sh
ENTRYPOINT ["sh", "/capture.sh"]
