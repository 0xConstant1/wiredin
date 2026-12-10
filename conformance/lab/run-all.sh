#!/bin/sh
# Rebuilds everything, runs every client against every probe and writes
# results/pcap/*.pcap, then records transcripts and diffs the ci and browser
# tiers. Takes about 10 minutes.
set -e
cd "$(dirname "$0")"
ALL="--profile clients --profile browsers"
docker compose $ALL down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf results && mkdir -p results/tlsprobe results/clients results/pyprobe results/fakedhe results/ip results/pcap
docker compose $ALL build
docker compose up -d tlsprobe pyprobe fakedhe
docker compose up -d capture-tls capture-py capture-dhe
sleep 2
for c in dotnet dotnet6 python okhttp openssl; do
  docker compose --profile clients run --rm -T $c > results/clients/$c.run.log 2>&1 &
done
docker compose --profile clients run --rm -T -e LAB_CLIENT=curl python > results/clients/curl.run.log 2>&1 &
for p in dotnet dotnet6 okhttp python openssl curl firefox chrome; do
  docker compose --profile clients run --rm -T -e LAB_PROFILE=$p wiredin > results/clients/wiredin-$p.run.log 2>&1 &
done
for b in firefox chrome; do
  docker compose --profile browsers run --rm -T $b > results/clients/$b.run.log 2>&1 &
done
wait
sleep 5
docker compose stop capture-tls capture-py capture-dhe
docker compose $ALL down -v --remove-orphans >/dev/null 2>&1
cd ..
go run ./cmd/conformance record -lab lab
go run ./cmd/conformance diff -lab lab -tier ci -baseline baseline.txt
go run ./cmd/conformance diff -lab lab -tier browser -baseline baseline-browser.txt
