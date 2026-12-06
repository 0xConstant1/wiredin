# Chrome reads trust from $HOME/.pki/nssdb; a fresh one per test.
N=chrome
echo "$(hostname -i | cut -d" " -f1) $(date +%s)" > /ip/$N.txt
IP=/ip/$N.txt
C=$N
run() {
  tag=$1; shift 2
  export HOME=$(mktemp -d)
  mkdir -p $HOME/.pki/nssdb
  certutil -N -d sql:$HOME/.pki/nssdb --empty-password
  certutil -A -n lab -t "C,," -i /certs/ca.pem -d sql:$HOME/.pki/nssdb
  python /drive.py chrome - "$tag" "$@" >> /out/$N.jsonl 2>>/out/$N.stderr
  rm -rf "$HOME"
}
. /tests.sh
echo "end $(date +%s)" >> $IP
echo $N done
