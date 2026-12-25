//go:build linux

// Command sniff writes the loopback's TCP packets to a pcap file until it is killed, for
// Android images that ship no tcpdump.
//
//	sniff lo.pcap
package main

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: sniff <file>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "sniff:", err)
		os.Exit(1)
	}
}

func run(name string) error {
	const (
		everyProtocol = 0x0300 // ETH_P_ALL, big-endian
		ipProtocol    = 14 + 9 // of an Ethernet frame's IPv4 header
		snapLen       = 1 << 18
	)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, everyProtocol)
	if err != nil {
		return fmt.Errorf("open packet socket: %w", err)
	}
	defer syscall.Close(fd)
	// Room for the flood of large segments a loopback carries.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, 64<<20)
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(snapLen, layers.LinkTypeEthernet); err != nil {
		return err
	}
	buf := make([]byte, snapLen)
	for {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return fmt.Errorf("read packet: %w", err)
		}
		// The loopback shows each packet twice, leaving and arriving.
		ll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok || ll.Pkttype == syscall.PACKET_OUTGOING || n <= ipProtocol ||
			buf[ipProtocol] != syscall.IPPROTO_TCP {
			continue
		}
		ci := gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: n, Length: n}
		if err := w.WritePacket(ci, buf[:n]); err != nil {
			return err
		}
	}
}
