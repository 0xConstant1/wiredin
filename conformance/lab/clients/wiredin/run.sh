# One process per test, as the browsers start one session per test.
p=${LAB_PROFILE:?LAB_PROFILE is required}
N=wiredin-$p
echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/$N.txt
IP=/ip/$N.txt
C=$N
# LAB_HTTP=nav: the profile's navigation stack, recorded apart.
[ "$LAB_HTTP" = nav ] && C=$N-nav
run() { wiredinclient $p "$@" >> /out/$N.jsonl 2>>/out/$N.stderr; true; }
. /tests.sh
echo "end $(date +%s)" >> $IP
echo $N done
