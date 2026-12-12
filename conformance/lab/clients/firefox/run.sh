# A fresh profile per test, trusting the lab CA.
N=firefox
echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/$N.txt
IP=/ip/$N.txt
C=$N
# LAB_HTTP=nav: navigations, recorded apart from the fetch run.
[ "$LAB_HTTP" = nav ] && C=$N-nav
run() {
  tag=$1; export LAB_SLEEP=$2; shift 2
  prof=$(mktemp -d)
  certutil -N -d sql:$prof --empty-password
  certutil -A -n lab -t "C,," -i /certs/ca.pem -d sql:$prof
  python /drive.py firefox "$prof" "$tag" "$@" >> /out/$N.jsonl 2>>/out/$N.stderr
  rm -rf "$prof"
}
. /tests.sh
echo "end $(date +%s)" >> $IP
echo $N done
