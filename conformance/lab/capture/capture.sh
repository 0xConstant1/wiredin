#!/bin/sh
# Captures every TCP packet in the probe's network namespace, with
# offloads off so each segment on the wire is one socket write.
ethtool -K eth0 gro off gso off tso off lro off 2>/dev/null
ethtool -k eth0 | grep -E 'segmentation-offload|receive-offload'
exec tcpdump -i eth0 -s 0 -U -w /pcap/$1.pcap tcp
