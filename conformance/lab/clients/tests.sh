# Sourced by each client's run.sh, which defines run() and C (its name, for
# the cookie probe's hostname).
T=https://tlsprobe P=https://pyprobe D=https://fakedhe
# capture-hellos.sh: two requests to hellocap, which closes after each, so
# the second connection offers the first one's session.
if [ -n "$LAB_HELLOS" ]; then
  run hellos 0 https://hello-$C.lab:8443/ https://hello-$C.lab:8443/
  return 0
fi
# capture-http.sh idle: the client keeps its connections to 8478 (h2) and
# 8477 (HTTP/1.1) idle for LAB_IDLE seconds, at http-$C-idle.lab, both runs
# at once.
if [ "$LAB_HTTP" = idle ]; then
  H=https://http-$C-idle.lab
  run h2-idle ${LAB_IDLE:-400} $H:8478/api?t=caps $H:8478/api?t=caps &
  run h1-idle ${LAB_IDLE:-400} $H:8477/api?t=caps $H:8477/api?t=caps &
  # Firefox alone PINGs an idle connection: 8488 leaves them unanswered.
  case $C in
    firefox|*-firefox) run h2-mute-ping ${LAB_IDLE:-400} $H:8488/api?t=caps & ;;
  esac
  wait
  return 0
fi
# capture-http.sh: a run per HTTP probe, each sharing one client's
# connections, at http-$C.lab so the records name the client. 8478 idles
# for minutes and is left out.
if [ -n "$LAB_HTTP" ]; then
  H=https://http-$C.lab
  run h2             0 $H:8470/api?t=caps $H:8470/api?t=caps post:$H:8470/api?t=post $H:8470/big
  run h2-late        0 $H:8471/api?t=caps $H:8471/api?t=caps
  run h2-table-size  0 $H:8472/api?t=caps $H:8472/api?t=caps $H:8472/api?t=caps
  run h2-goaway      0 $H:8473/api?t=caps $H:8473/api?t=caps
  run h2-malformed   0 $H:8474/api?t=caps
  run h2-push        0 $H:8475/api?t=caps
  run h1-close       0 $H:8476/api?t=caps $H:8476/api?t=caps
  run h1             0 $H:8477/api?t=caps post:$H:8477/api?t=post $H:8477/api?t=caps
  run h2-refused     0 $H:8479/api?t=caps $H:8479/api?t=caps $H:8479/api?t=caps
  run h2-table-64k   0 $H:8480/api?t=caps $H:8480/api?t=caps
  run h2-stale-post  0 $H:8481/api?t=caps post:$H:8481/api?t=post
  run h1-stale-post  0 $H:8482/api?t=caps post:$H:8482/api?t=post
  # The rest need h2 (python and openssl have none) and are not navigations.
  case $C in python|*-python|openssl|*-openssl|*-nav) return 0 ;; esac
  set --
  for f in ping-size settings-ack-len data-too-large headers-too-large data-stream-0 headers-stream-0 \
    settings-on-stream ping-on-stream window-zero data-padding continuation-alone headers-cut \
    hpack-index hpack-size hpack-truncated settings-push-1 settings-push-2 settings-window \
    settings-max-frame window-overflow stream-window-overflow; do
    set -- "$@" $H:8483/err/$f
  done
  run h2-faults       0 "$@"
  run h2-no-settings  0 $H:8484/api?t=caps
  run h2-refused-all  0 $H:8485/api?t=caps post:$H:8485/api?t=post
  run h2-table-1m     0 $H:8486/api?t=caps $H:8486/api?t=caps
  case $C in
    # A body whose first bytes come 500 ms after the request, on a new
    # connection and on a used one.
    *dotnet|*dotnet6|*okhttp) run h2-late-body 0 late:$H:8487/api?t=post late:$H:8487/api?t=post ;;
    # Responses left unread while the probe overruns the connection's window.
    *chrome|*firefox) run h2-flood 0 hold:$H:8489/a hold:$H:8489/b hold:$H:8489/c hold:$H:8489/d ;;
  esac
  return 0
fi
run control      0 $T:8441/api?t=caps
run x448-hrr     0 $T:8442/api?t=caps
run hrr-resume   0 $T:8443/api?t=caps $T:8443/api?t=search $T:8443/api?t=search
run tls12-c028   0 $T:8444/api?t=caps
run ffdhe-hrr    0 $T:8445/api?t=caps
# Round 2: other things the fake ClientHellos advertise.
run tls12-x448      0 $T:8446/api?t=caps
run tls12-sha224    0 $T:8447/api?t=caps
run extra-negserial 0 $T:8448/api?t=caps
run extra-brainpool 0 $T:8449/api?t=caps
run leaf-rsapss     0 $T:8450/api?t=caps
run leaf-ed448      0 $T:8451/api?t=caps
run leaf-brainpool  0 $T:8452/api?t=caps
run leaf-mldsa      0 $T:8453/api?t=caps
run tls12-dhe-gcm   0 $T:8454/api?t=caps
run tls12-dhe-cbc   0 $T:8455/api?t=caps
run dhe-small       0 $D:8464/api?t=caps
run dhe-large       0 $D:8465/api?t=caps
run pha             0 $P:8460/api?t=caps
run reneg           0 $P:8461/api?t=caps
run pha-then-reneg  0 $P:8460/api?t=caps $P:8461/api?t=caps
run resume          0 $P:8463/api?t=caps $P:8463/api?t=caps
run reneg-interleave 0 $P:8466/api?t=caps
run reneg-eof       0 $P:8467/api?t=caps
run tls12-closenotify 0 $D:8468/api?t=caps
run tls13-eof-after-sh 0 $D:8469/api?t=caps
# Fingerprint only: every client "fails" here. Three tries to show the order is stable.
run hrr-cookie      0 https://cookie-$C.lab:8462/ https://cookie-$C.lab:8462/ https://cookie-$C.lab:8462/
