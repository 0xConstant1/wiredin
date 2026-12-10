echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/nzbget.txt
IP=/ip/nzbget.txt
C=nzbget
run() { /client "$@" >> /out/nzbget.jsonl 2>>/out/nzbget.stderr; }
. /tests.sh
echo "end $(date +%s)" >> $IP
echo nzbget done
