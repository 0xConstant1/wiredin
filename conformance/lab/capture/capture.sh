#!/bin/sh
# Captures the probe's own TCP packets, with offloads off so each segment on
# the wire is one socket write. The host filter matters: once a client's
# container is gone the bridge floods what is still sent to it (8468's FIN,
# 2 s after the handshake) to every port, so other captures see it too.
ethtool -K eth0 gro off gso off tso off lro off 2>/dev/null
ethtool -k eth0 | grep -E 'segmentation-offload|receive-offload'
# A 64 MiB buffer, so the 4 MiB responses of the HTTP probes drop nothing.
IP=$(ip -4 -o addr show eth0 | awk '{sub("/.*", "", $4); print $4}')
exec tcpdump -i eth0 -s 0 -B 65536 -U -w "/pcap/$1.pcap" "tcp and host ${IP:?no address on eth0}"
