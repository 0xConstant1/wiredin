#!/bin/sh
# Builds httpprobe and the clients, runs each client's HTTP script (tests.sh
# with LAB_HTTP) against the probe, and leaves one record per connection in
# results/http/http-<client>.lab-<port>-<n>.json, the probe's log in
# results/http/log.txt and the TCP segments in results/pcap/http.pcap.
# Then: go run ./cmd/conformance record -layer http -lab lab
#
# capture-http.sh [ref] [browser] [wiredin] [wiredin-browser]: ref runs the ci
# reference clients, browser Chrome and Firefox, wiredin the wiredin-<profile>
# clients on httpc for the ci profiles, and wiredin-browser those for chrome
# and firefox; all four by default.
set -e
cd "$(dirname "$0")"
P="--profile clients --profile browsers --profile http"
SETS=${*:-ref browser wiredin wiredin-browser}
# The ci clients other than curl, and the profiles standing in for them.
CI="dotnet dotnet6 okhttp python openssl"
BROWSERS="chrome firefox"
BUILD=""
for s in $SETS; do
  case $s in
    ref) BUILD="$BUILD $CI" ;;
    browser) BUILD="$BUILD $BROWSERS" ;;
    wiredin|wiredin-browser) BUILD="$BUILD wiredin" ;;
    *) echo "unknown set $s" >&2; exit 2 ;;
  esac
done
docker compose $P down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf results/http results/pcap/http.pcap results/clients/*.http.log
mkdir -p results/http results/clients results/ip results/pcap
docker compose $P build httpprobe capture-http $BUILD
docker compose $P up -d httpprobe capture-http
sleep 2
for s in $SETS; do
  case $s in
    ref)
      for c in $CI; do
        docker compose $P run --rm -T -e LAB_HTTP=1 $c > results/clients/$c.http.log 2>&1
      done
      docker compose $P run --rm -T -e LAB_HTTP=1 -e LAB_CLIENT=curl python > results/clients/curl.http.log 2>&1
      ;;
    browser)
      for b in $BROWSERS; do
        docker compose $P run --rm -T -e LAB_HTTP=1 $b > results/clients/$b.http.log 2>&1
      done
      ;;
    wiredin)
      for p in $CI; do
        docker compose $P run --rm -T -e LAB_HTTP=1 -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.http.log 2>&1
      done
      ;;
    wiredin-browser)
      for p in $BROWSERS; do
        docker compose $P run --rm -T -e LAB_HTTP=1 -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.http.log 2>&1
      done
      ;;
  esac
done
sleep 2
docker compose $P stop httpprobe capture-http
docker compose $P logs --no-log-prefix httpprobe > results/http/log.txt
docker compose $P down -v --remove-orphans >/dev/null 2>&1
cat results/http/log.txt
