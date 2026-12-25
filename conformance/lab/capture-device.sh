#!/bin/sh
# Serves the HTTP probes to a real device, whose browser walks through them by
# itself after a few taps (httpprobe/device.html), one container per device:
#
#   capture-device.sh <name> <address> <offset>
#   capture-device.sh edge 127.0.0.1 0
#   capture-device.sh iphone 192.168.1.2 1000
#
# Open https://<address>:<8503+offset>/lab/tap/0 on the device and accept the
# lab CA's certificate. Records land in results/device/<name>. The container
# runs until: docker rm -f wiredin-device-<name>
# Then: go run ./cmd/conformance device -lab lab <name> <client>
#
# All but a loopback address are served on every interface: Docker Desktop
# fails at random to publish this many ports on one.
#
# Ports from 8500 up lead to a probe that has a port already, for the runs that
# want an origin of their own.
set -e
cd "$(dirname "$0")"
NAME=${1:?name} ADDR=${2:?address} OFF=${3:?offset}
export MSYS_NO_PATHCONV=1
case $ADDR in 127.*) BIND=$ADDR ;; *) BIND=0.0.0.0 ;; esac
HERE=$(pwd -W 2>/dev/null || pwd)
docker build -q -t wiredin-device -f httpprobe/Dockerfile ..
mkdir -p results/device/certs "results/device/$NAME"
docker run --rm -v "$HERE/certs/gen.sh:/gen.sh:ro" -v "$HERE/results/device/certs:/certs" alpine:3.22 \
  sh -c "apk add -q openssl && sh /gen.sh" >/dev/null 2>&1
set -- -p "$BIND:$((8470 + OFF))-$((8499 + OFF)):8470-8499"
for door in 8500:8470 8501:8470 8502:8477 8503:8470 8504:8477 8505:8477 8506:8477; do
  set -- "$@" -p "$BIND:$((${door%:*} + OFF)):${door#*:}"
done
docker run -d --name "wiredin-device-$NAME" "$@" -v "$HERE/results/device/certs:/certs:ro" \
  -v "$HERE/results/device/$NAME:/out" wiredin-device
echo "https://$ADDR:$((8503 + OFF))/lab/tap/0"
