#!/bin/sh
# Builds httpprobe and the clients, runs each client's HTTP script (tests.sh
# with LAB_HTTP) against the probe, and leaves one record per connection in
# results/http/http-<client>.lab-<port>-<n>.json, the probe's log in
# results/http/log.txt and the TCP segments in results/pcap/http.pcap
# (tcpdump's log, with its drop count, in results/pcap/http.log).
# Then: go run ./cmd/conformance record -layer http -lab lab
#
# capture-http.sh [ref] [browser] [wiredin] [wiredin-browser] [nav]
# [wiredin-nav] [idle] [wiredin-idle] [more] [wiredin-more]
# [wiredin-device] [wiredin-android]: ref runs the ci reference clients,
# browser Chrome and Firefox, wiredin the wiredin-<profile> clients on httpc
# for the ci profiles, and wiredin-browser those for chrome and firefox; all
# four by default. nav runs the browsers' navigations (chrome-nav,
# firefox-nav), and wiredin-nav the wiredin clients' (wiredin-chrome-nav,
# wiredin-firefox-nav). idle runs every reference client at once against 8478
# and 8477, keeping its connections idle for LAB_IDLE seconds (400 by
# default), as <client>-idle, alongside the sets after it; wiredin-idle does
# the same for every wiredin-<profile> but curl, as wiredin-<profile>-idle.
# more runs the reference clients that speak h2 at once against 8490 to 8499
# and what takes minutes elsewhere, as <client>-more, and wiredin-more the
# wiredin-<profile> clients, as wiredin-<profile>-more; both run alongside the
# sets after them, and LAB_MODES=more leaves out the runs that take minutes.
# wiredin-device runs all of those for the profiles whose references are
# devices (capture-device.sh), safari alone of them idle, at once.
# wiredin-android runs all but the navigations for android-okhttp, whose
# reference is an app (clients/android/capture.sh).
set -e
cd "$(dirname "$0")"
P="--profile clients --profile browsers --profile http"
SETS=${*:-ref browser wiredin wiredin-browser}
IDLE=${LAB_IDLE:-400}
MODES=${LAB_MODES:-more wait}
# The ci clients other than curl, and the profiles standing in for them.
CI="dotnet dotnet6 okhttp python openssl"
BROWSERS="chrome firefox"
MORE="dotnet dotnet6 okhttp"
DEVICES="edge chrome-android safari"
BUILD=""
for s in $SETS; do
  case $s in
    ref) BUILD="$BUILD $CI" ;;
    browser|nav) BUILD="$BUILD $BROWSERS" ;;
    idle) BUILD="$BUILD $CI $BROWSERS" ;;
    more) BUILD="$BUILD $MORE python $BROWSERS" ;;
    wiredin|wiredin-browser|wiredin-nav|wiredin-idle|wiredin-more|wiredin-device|wiredin-android) BUILD="$BUILD wiredin" ;;
    *) echo "unknown set $s" >&2; exit 2 ;;
  esac
done
docker compose $P down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf results/http results/pcap/http.pcap results/clients/*.http.log results/clients/*.idle.log results/clients/*.more.log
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
      for p in $CI curl; do
        docker compose $P run --rm -T -e LAB_HTTP=1 -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.http.log 2>&1
      done
      ;;
    nav)
      for b in $BROWSERS; do
        docker compose $P run --rm -T -e LAB_HTTP=nav $b > results/clients/$b-nav.http.log 2>&1
      done
      ;;
    wiredin-nav)
      for p in $BROWSERS; do
        docker compose $P run --rm -T -e LAB_HTTP=nav -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p-nav.http.log 2>&1
      done
      ;;
    idle)
      for c in $CI $BROWSERS; do
        docker compose $P run --rm -T -e LAB_HTTP=idle -e LAB_IDLE=$IDLE $c > results/clients/$c.idle.log 2>&1 &
      done
      docker compose $P run --rm -T -e LAB_HTTP=idle -e LAB_IDLE=$IDLE -e LAB_CLIENT=curl python > results/clients/curl.idle.log 2>&1 &
      ;;
    wiredin-idle)
      for p in $CI $BROWSERS; do
        docker compose $P run --rm -T -e LAB_HTTP=idle -e LAB_IDLE=$IDLE -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.idle.log 2>&1 &
      done
      ;;
    more)
      for c in $MORE $BROWSERS; do
        for m in $MODES; do
          docker compose $P run --rm -T -e LAB_HTTP=$m $c > results/clients/$c.$m.more.log 2>&1 &
        done
      done
      docker compose $P run --rm -T -e LAB_HTTP=more -e LAB_CLIENT=curl python > results/clients/curl.more.log 2>&1 &
      ;;
    wiredin-more)
      for p in $MORE $BROWSERS; do
        for m in $MODES; do
          docker compose $P run --rm -T -e LAB_HTTP=$m -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.$m.more.log 2>&1 &
        done
      done
      docker compose $P run --rm -T -e LAB_HTTP=more -e LAB_PROFILE=curl wiredin > results/clients/wiredin-curl.more.log 2>&1 &
      ;;
    wiredin-device)
      for p in $DEVICES; do
        for m in 1 nav more; do
          docker compose $P run --rm -T -e LAB_HTTP=$m -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.$m.http.log 2>&1 &
        done
      done
      docker compose $P run --rm -T -e LAB_HTTP=idle -e LAB_IDLE=$IDLE -e LAB_PROFILE=safari wiredin > results/clients/wiredin-safari.idle.log 2>&1 &
      ;;
    wiredin-android)
      # In the app's order, as more and wait both open 8478.
      for m in 1 more; do
        docker compose $P run --rm -T -e LAB_HTTP=$m -e LAB_PROFILE=android-okhttp wiredin > results/clients/wiredin-android-okhttp.$m.http.log 2>&1
      done
      for m in wait idle; do
        docker compose $P run --rm -T -e LAB_HTTP=$m -e LAB_IDLE=$IDLE -e LAB_PROFILE=android-okhttp wiredin > results/clients/wiredin-android-okhttp.$m.http.log 2>&1 &
      done
      ;;
    wiredin-browser)
      for p in $BROWSERS; do
        docker compose $P run --rm -T -e LAB_HTTP=1 -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.http.log 2>&1
      done
      ;;
  esac
done
wait
sleep 2
docker compose $P stop httpprobe capture-http
docker compose $P logs --no-log-prefix httpprobe > results/http/log.txt
docker compose $P logs --no-log-prefix capture-http > results/pcap/http.log
docker compose $P down -v --remove-orphans >/dev/null 2>&1
cat results/http/log.txt
