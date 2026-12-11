#!/bin/sh
# Builds the stack clients and httpprobe, runs each client's HTTP script
# (tests.sh with LAB_HTTP) against the probe, and leaves one record per
# connection in results/http/http-<client>.lab-<port>-<n>.json, the probe's
# log in results/http/log.txt and the TCP segments in results/pcap/http.pcap.
# Then: go run ./cmd/conformance record -layer http -lab lab
set -e
cd "$(dirname "$0")"
P="--profile clients --profile http"
docker compose $P down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf results/http results/pcap/http.pcap results/clients/*.http.log
mkdir -p results/http results/clients results/ip results/pcap
docker compose $P build httpprobe capture-http dotnet dotnet6 okhttp python openssl
docker compose $P up -d httpprobe capture-http
sleep 2
for c in dotnet dotnet6 okhttp python openssl; do
  docker compose $P run --rm -T -e LAB_HTTP=1 $c > results/clients/$c.http.log 2>&1
done
docker compose $P run --rm -T -e LAB_HTTP=1 -e LAB_CLIENT=curl python > results/clients/curl.http.log 2>&1
sleep 2
docker compose $P stop httpprobe capture-http
docker compose $P logs --no-log-prefix httpprobe > results/http/log.txt
docker compose $P down -v --remove-orphans >/dev/null 2>&1
cat results/http/log.txt
