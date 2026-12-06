cp /certs/ca.pem /usr/local/share/ca-certificates/lab.crt && update-ca-certificates >/dev/null 2>&1
echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/dotnet.txt
IP=/ip/dotnet.txt
C=dotnet
run() { dotnet /app/lab.dll "$@" >> /out/dotnet.jsonl 2>>/out/dotnet.stderr; }
. /tests.sh
echo "end $(date +%s)" >> $IP
echo dotnet done
