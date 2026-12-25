#!/bin/sh
# Runs tests.sh in the OkHttp app on an Android device that adb can root, against
# an httpprobe on the device itself, and leaves the records and packets in results/http
# and results/pcap, as capture-http.sh does, or in those of $LAB_RESULTS.
#
# The device's loopback gets 5 ms of delay: without it the probe acknowledges each segment
# before the app writes the next, and Nagle's algorithm never joins two, as it does over any
# network.
#
# capture.sh <serial> [mode...]: modes are tests.sh's LAB_HTTP values, by default all it
# has for a client that is no browser: 1 more wait idle. ADB is the adb to use, and
# build.sh's packages are in results/android. The CA is results/device/certs.
set -e
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
SERIAL=$1
shift
[ $# -gt 0 ] || set -- 1 more wait idle
D=/data/local/tmp/lab
B=results/android
OUT=${LAB_RESULTS:-results}
adb() { "${ADB:-adb}" -s "$SERIAL" "$@"; }

export CGO_ENABLED=0 GOOS=linux GOARCH="${LAB_GOARCH:-amd64}"
go build -o $B/httpprobe ./httpprobe
go build -o $B/sniff ./clients/android/sniff

adb root
adb wait-for-device
adb shell "pkill sniff; pkill httpprobe; rm -rf $D; mkdir -p $D/http $D/certs"
for n in 0 1 2 3 4 5; do adb install -r $B/client$n.apk; done
adb push $B/httpprobe $B/sniff clients/tests.sh clients/android/run.sh $D/
adb push results/device/certs/ca.pem results/device/certs/ca.key $D/certs/
adb shell "cd $D; chmod 755 sniff httpprobe
  (./sniff http.pcap > sniff.log 2>&1 &)
  (./httpprobe -cap 20m -out http -ca-cert certs/ca.pem -ca-key certs/ca.key > probe.log 2>&1 &)
  tc qdisc add dev lo root netem delay 5ms limit 10000 || exit 1
  sleep 2; logcat -c
  for m in $*; do
    case \$m in
      wait|idle) LAB_HTTP=\$m LAB_IDLE=${LAB_IDLE:-400} sh ./run.sh & ;;
      *) LAB_HTTP=\$m sh ./run.sh ;;
    esac
  done
  wait; sleep 2; tc qdisc del dev lo root; pkill sniff; pkill httpprobe; sleep 1
  logcat -d -s lab > lab.log; cat probe.log sniff.log"
rm -rf "$OUT/http"
mkdir -p "$OUT/pcap"
adb pull $D/http "$OUT/" > /dev/null
adb pull $D/http.pcap "$OUT/pcap/http.pcap"
adb pull $D/lab.log $B/lab.log
adb shell "getprop ro.build.fingerprint; pm list packages --apex-only --show-versioncode | grep conscrypt"
