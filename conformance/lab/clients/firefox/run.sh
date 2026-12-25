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
  # Mozilla's happy-eyeballs-release-rollout turns this on seconds after a fresh profile's
  # start, and Firefox then shares no connection it opened before. Have it on from the start.
  echo 'user_pref("network.http.happy_eyeballs_enabled", true);' > $prof/user.js
  python /drive.py firefox "$prof" "$tag" "$@" >> /out/$N.jsonl 2>>/out/$N.stderr
  rm -rf "$prof"
}
. /tests.sh
echo "end $(date +%s)" >> $IP
echo $N done
