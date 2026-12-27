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
# curl on the same OpenSSL 3.5.
C=curl
if [ -n "$LAB_HTTP$LAB_HELLOS" ]; then
# One curl for the run's URLs, so they share its connections and sessions;
# curl offers h2 unless told otherwise.
head -c 1024 /dev/zero > /tmp/post.bin
head -c 2097152 /dev/zero > /tmp/post2m.bin
[ -p /tmp/slow ] || mkfifo /tmp/slow
# A sleep spaces the URLs that far apart (--rate), so the first's connection
# sits idle in curl's cache meanwhile.
run() { tag=$1; rate=$2; shift 2; n=$#
  for u in "$@"; do
    [ $# -gt $n ] && set -- "$@" --next
    set -- "$@" -s -o /dev/null --cacert /certs/ca.pem -A "lab/curl/$tag" -w '%{http_code}/%{http_version} '
    case $u in
      cookie:*) set -- "$@" -b "a=1" "${u#cookie:}" ;;
      cookies:*) set -- "$@" -b "a=1; session=0123456789abcdefghijklmnop" "${u#cookies:}" ;;
      field:*) set -- "$@" -H "X-Big: $(head -c 3100 /dev/zero | tr '\0' x)" "${u#field:}" ;;
      expect:*) set -- "$@" --data-binary @/tmp/post2m.bin -H "Content-Type: application/octet-stream" "${u#expect:}" ;;
      late:*) set -- "$@" -X POST -T /tmp/slow "${u#late:}" ;;
      post:*) set -- "$@" --data-binary @/tmp/post.bin -H "Content-Type: application/octet-stream" "${u#post:}" ;;
      *) set -- "$@" "$u" ;;
    esac
  done
  shift $n
  [ "$rate" -gt 0 ] && set -- --rate 1/${rate}s "$@"
  case "$*" in *"/tmp/slow"*) (exec 3>/tmp/slow; sleep 1; head -c 1024 /dev/zero >&3; sleep 0.5; head -c 1024 /dev/zero >&3) & ;; esac
  r=$(curl "$@" 2>&1); rc=$?
  echo "{\"client\":\"curl-openssl\",\"test\":\"$tag\",\"ok\":$([ $rc = 0 ] && echo true || echo false),\"detail\":\"rc=$rc $r\"}" >> /out/curl.jsonl
}
else
run() { tag=$1; shift 2; for u in "$@"; do
  r=$(curl -s -o /dev/null --cacert /certs/ca.pem --http1.1 -A "lab/curl/$tag" -w '%{http_code} %{ssl_verify_result}' "$u" 2>&1); rc=$?
  echo "{\"client\":\"curl-openssl\",\"test\":\"$tag\",\"url\":\"$u\",\"ok\":$([ $rc = 0 ] && echo true || echo false),\"detail\":\"rc=$rc $r\"}" >> /out/curl.jsonl
done; }
fi
. /tests.sh
echo "end $(date +%s)" >> $IP
echo curl done
