if [ "$LAB_CLIENT" != curl ]; then
echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/python.txt
IP=/ip/python.txt
C=python
run() { python3 /client.py "$@" >> /out/python.jsonl 2>>/out/python.stderr; }
. /tests.sh
echo "end $(date +%s)" >> $IP
exit 0
fi
echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/curl.txt
IP=/ip/curl.txt
# curl on the same OpenSSL 3.5, standing in for NZBGet's own OpenSSL client.
C=curl
run() { tag=$1; shift 2; for u in "$@"; do
  r=$(curl -s -o /dev/null --cacert /certs/ca.pem --http1.1 -A "lab/curl/$tag" -w '%{http_code} %{ssl_verify_result}' "$u" 2>&1); rc=$?
  echo "{\"client\":\"curl-openssl\",\"test\":\"$tag\",\"url\":\"$u\",\"ok\":$([ $rc = 0 ] && echo true || echo false),\"detail\":\"rc=$rc $r\"}" >> /out/curl.jsonl
done; }
. /tests.sh
echo "end $(date +%s)" >> $IP
echo curl done
