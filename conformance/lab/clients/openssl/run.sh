echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/openssl.txt
IP=/ip/openssl.txt
C=openssl
run() { /client "$@" >> /out/openssl.jsonl 2>>/out/openssl.stderr; }
. /tests.sh
echo "end $(date +%s)" >> $IP
echo openssl done
