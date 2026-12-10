#!/bin/sh
# Builds the stack clients and hellocap, has each client make two requests to
# hellocap, and writes results/hellos/hello-<client>.lab-1.hex (the first
# hello) and -2.hex (the next, offering the first one's session where the
# client resumes), with hellocap's log in results/hellos/log.txt.
set -e
cd "$(dirname "$0")"
P="--profile clients --profile hellos"
docker compose $P down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf results/hellos && mkdir -p results/hellos results/clients results/ip
docker compose $P build hellocap dotnet dotnet6 okhttp python openssl
docker compose $P up -d hellocap
for c in dotnet dotnet6 okhttp python openssl; do
  docker compose $P run --rm -T -e LAB_HELLOS=1 $c > results/clients/$c.hellos.log 2>&1
done
docker compose $P run --rm -T -e LAB_HELLOS=1 -e LAB_CLIENT=curl python > results/clients/curl.hellos.log 2>&1
docker compose $P logs --no-log-prefix hellocap > results/hellos/log.txt
docker compose $P down -v --remove-orphans >/dev/null 2>&1
cat results/hellos/log.txt
