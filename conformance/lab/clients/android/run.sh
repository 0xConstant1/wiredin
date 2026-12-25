# Runs on the device, as root, in the directory capture.sh pushed: tests.sh with
# each run in an app process of its own, in a package no other run is using.
C=android-okhttp
cd "$(dirname "$0")"
run() {
  tag=$1 sleep=$2
  shift 2
  while :; do
    for n in 0 1 2 3 4 5; do
      mkdir lock$n 2>/dev/null && break 2
    done
    sleep 0.2
  done
  am instrument -w -e tag "$tag" -e sleep "$sleep" -e urls "$*" lab.okhttp$n/lab.okhttp.Client >> am.log 2>&1
  rmdir lock$n
}
. ./tests.sh
