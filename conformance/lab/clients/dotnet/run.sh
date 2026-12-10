cp /certs/ca.pem /usr/local/share/ca-certificates/lab.crt && update-ca-certificates >/dev/null 2>&1
C=${LAB_NAME:-dotnet}
echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/$C.txt
IP=/ip/$C.txt
run() { /app/lab "$@" >> /out/$C.jsonl 2>>/out/$C.stderr; }
. /tests.sh
echo "end $(date +%s)" >> $IP
echo $C done
