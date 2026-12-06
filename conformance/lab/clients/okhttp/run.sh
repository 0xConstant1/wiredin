echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/okhttp.txt
IP=/ip/okhttp.txt
C=okhttp
run() { java -cp '/app:/app/*' Client "$@" >> /out/okhttp.jsonl 2>>/out/okhttp.stderr; }
. /tests.sh
echo "end $(date +%s)" >> $IP
echo okhttp done
