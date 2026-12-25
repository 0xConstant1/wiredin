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
# capture-http.sh more: the probes that ask what the others leave open, at
# http-$C-more.lab; wait is those that take minutes.
if [ "$LAB_HTTP" = more ]; then
  H=https://http-$C-more.lab
  case $C in python|*-python|openssl|*-openssl) return 0 ;; esac
  run h1-required  0 $H:8490/api?t=caps $H:8490/api?t=caps post:$H:8490/api?t=post
  run h2-reset     0 $H:8498/api?t=caps $H:8498/api?t=caps $H:8498/api?t=caps
  run h2-shut      0 $H:8491/api?t=caps post:$H:8491/api?t=post
  run h2-table-max 0 $H:8492/api?t=caps $H:8492/api?t=caps
  run tls12-again  0 $H:8495/api?t=caps $H:8495/api?t=caps
  case $C in
    *chrome|*firefox|*edge|*chrome-android|*safari) run h2-cookies 0 cookie:a=1\;session=0123456789abcdefghijklmnop $H:8470/api?t=caps $H:8470/api?t=caps
      run h1-cookies 0 cookie:a=1\;session=0123456789abcdefghijklmnop $H:8477/api?t=caps
      run h2-lengths 0 len0:$H:8470/a len5:$H:8470/b len50:$H:8470/c len500:$H:8470/d ;;
    *curl) run h2-cookies 0 cookie:$H:8470/a cookies:$H:8470/b cookies:$H:8470/c
      run h2-field 0 field:$H:8470/api?t=big
      run h2-slow-body 0 late:$H:8487/api?t=post
      run h1-expect 0 expect:$H:8477/api?t=post
      run h1-continue 0 expect:$H:8499/api?t=post
      run h2-expect 0 expect:$H:8478/api?t=post ;;
    *) run h2-cookies 0 cookie:$H:8470/api?t=caps cookie:$H:8470/api?t=caps
      run h1-continue 0 expect:$H:8499/api?t=post
      run h1-expect 0 expect:$H:8477/api?t=post
      run h2-expect 0 expect:$H:8478/api?t=post ;;
  esac
  case $C in *curl) return 0 ;; esac
  # Headers an app adds with HttpHeaders.Add, which .NET parses and writes its own way.
  case $C in *dotnet|*dotnet6) run headers 0 headers:$H:8470/headers headers:$H:8477/headers ;; esac
  run h2-drop 0 $H:8496/api?t=caps wait:5 $H:8496/api?t=caps &
  run h1-drop 0 $H:8497/api?t=caps wait:5 $H:8497/api?t=caps &
  wait
  return 0
fi
if [ "$LAB_HTTP" = wait ]; then
  H=https://http-$C-more.lab
  case $C in python|*-python|openssl|*-openssl|*curl) return 0 ;; esac
  run h2-quiet 0 $H:8478/api?t=caps wait:12 $H:8478/api?t=caps wait:8 $H:8478/api?t=caps &
  run h1-slow 0 $H:8493/api?t=slow &
  run h2-refusal-latch 0 $H:8476/a wait:20 $H:8476/b wait:100 $H:8476/c wait:200 $H:8476/d &
  run no-settings-latch 0 $H:8484/a wait:5 $H:8484/b wait:180 $H:8484/c &
  wait
  return 0
fi
# A device's navigations (httpprobe/device.html) are these alone.
case $LAB_HTTP$C in nav*edge-nav|nav*chrome-android-nav|nav*safari-nav)
  H=https://http-$C.lab
  for port in 8470 8477; do
    first=warned; [ $port = 8477 ] && first=hop
    run nav-taps 0 $first:$H:$port/lab/tap/0 link:$H:$port/lab/tap/1 cookie:a=1\;session=0123456789abcdefghijklmnop link:$H:$port/lab/tap/2 form:$H:$port/lab/tap/3
  done
  return 0 ;;
esac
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
  case $C in *-nav)
    run nav-from-page 0 $H:8470/a link:$H:8470/b cookie:a=1\;session=0123456789abcdefghijklmnop link:$H:8470/c form:$H:8470/d
    run nav-from-page-h1 0 $H:8477/a cookie:a=1\;session=0123456789abcdefghijklmnop link:$H:8477/c form:$H:8477/d ;;
  esac
  run h2-stale-post  0 $H:8481/api?t=caps post:$H:8481/api?t=post
  run h1-stale-post  0 $H:8482/api?t=caps post:$H:8482/api?t=post
  # The rest need h2 (python and openssl have none) and are not navigations.
  case $C in python|*-python|openssl|*-openssl|*-nav) return 0 ;; esac
  set --
  for f in ping-size settings-ack-len data-too-large headers-too-large data-stream-0 headers-stream-0 \
    settings-on-stream ping-on-stream window-zero data-padding continuation-alone headers-cut \
    hpack-index hpack-size hpack-truncated settings-push-1 settings-push-2 settings-window \
    settings-max-frame window-overflow stream-window-overflow stream-window-zero; do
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
    *chrome|*firefox|*edge|*chrome-android|*safari) run h2-flood 0 hold:$H:8489/a hold:$H:8489/b hold:$H:8489/c hold:$H:8489/d ;;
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
