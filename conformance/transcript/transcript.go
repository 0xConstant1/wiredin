// Package transcript turns packet captures of probe connections into
// per-client, per-probe transcripts of what each side sent.
package transcript

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type Event struct {
	Dir   string  `json:"dir"`             // "c" client→server, "s" server→client
	Kind  string  `json:"kind"`            // "write", "record", "enc", "hs", "alert", "ccs", "fin", "rst", "keepalive"
	Type  int     `json:"type,omitempty"`  // record content type, handshake msg type, alert description
	Level int     `json:"level,omitempty"` // alert level
	Len   int     `json:"len,omitempty"`   // write payload or record length
	At    float64 `json:"at,omitempty"`    // write/fin/rst/keepalive: milliseconds since the connection started
}

type Conn struct {
	Start  time.Time `json:"start"`
	Events []Event   `json:"events"`
	Close  string    `json:"close"` // "c-fin", "s-fin", "c-rst", "s-rst", "none"
}

type Transcript struct {
	Client string `json:"client"`
	Port   int    `json:"port"`
	Conns  []Conn `json:"conns"`
}

type tuple struct {
	a, b netip.AddrPort
}

type tracked struct {
	name           string
	client, server netip.AddrPort
	conn           Conn
	streams        [2]stream // 0 client→server, 1 server→client
	parsers        [2]tlsParser
	finished       [2]bool
}

// Who names the client at ip when a connection starts at at, or reports
// that the connection is not from a known client.
type Who func(ip string, at time.Time) (string, bool)

// ByIP names clients by source IP alone.
func ByIP(m map[string]string) Who {
	return func(ip string, _ time.Time) (string, bool) {
		name, ok := m[ip]
		return name, ok
	}
}

// Parse reads a pcap and returns one transcript per client and server port.
// Connections who does not know are dropped and counted. A nil who keeps
// every connection, named by IP.
func Parse(r io.Reader, who Who) (ts []Transcript, dropped int, err error) {
	order, dropped, err := track(r, who)
	if err != nil {
		return nil, 0, err
	}
	byKey := map[string]*Transcript{}
	var keys []string
	for _, t := range order {
		name := t.name
		k := fmt.Sprintf("%s\x00%05d", name, t.server.Port())
		tr := byKey[k]
		if tr == nil {
			tr = &Transcript{Client: name, Port: int(t.server.Port())}
			byKey[k] = tr
			keys = append(keys, k)
		}
		tr.Conns = append(tr.Conns, t.conn)
	}
	sort.Strings(keys)
	for _, k := range keys {
		tr := byKey[k]
		sort.SliceStable(tr.Conns, func(i, j int) bool { return tr.Conns[i].Start.Before(tr.Conns[j].Start) })
		ts = append(ts, *tr)
	}
	return ts, dropped, nil
}

// PcapConn is one TCP connection in a capture, with its endpoints.
type PcapConn struct {
	Client, Server netip.AddrPort
	Conn
}

// ParseConns reads a pcap and returns every TCP connection in it, in the
// order each was first seen.
func ParseConns(r io.Reader) ([]PcapConn, error) {
	order, _, err := track(r, nil)
	if err != nil {
		return nil, err
	}
	conns := make([]PcapConn, len(order))
	for i, t := range order {
		conns[i] = PcapConn{Client: t.client, Server: t.server, Conn: t.conn}
	}
	return conns, nil
}

// packetReader reads a capture file's packets.
type packetReader interface {
	gopacket.PacketDataSource
	LinkType() layers.LinkType
}

// newPacketReader reads tcpdump's pcap or the pcapng Windows' pktmon writes.
func newPacketReader(r io.Reader) (packetReader, error) {
	br := bufio.NewReader(r)
	if magic, _ := br.Peek(4); string(magic) == "\x0a\x0d\x0d\x0a" {
		ng, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		return pktmonReader{ng}, err
	}
	return pcapgo.NewReader(br)
}

// pktmonReader reads the pcapng pktmon writes, which calls the 802.11 frames
// of a Wi-Fi adapter Ethernet.
type pktmonReader struct{ *pcapgo.NgReader }

func (r pktmonReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := r.NgReader.ReadPacketData()
	if err != nil {
		return nil, ci, err
	}
	return fromWiFi(data), ci, nil
}

// fromWiFi returns an 802.11 data frame as the Ethernet frame it carries, its
// addresses left zero, and any other frame as it is.
func fromWiFi(frame []byte) []byte {
	const (
		header     = 24   // of an 802.11 data frame
		dataFrame  = 0x08 // the frame control's type and version bits
		qosFrame   = 0x80
		etherAddrs = 12
	)
	snap := []byte{0xaa, 0xaa, 3, 0, 0, 0} // LLC and SNAP, ahead of the EtherType
	if len(frame) == 0 || frame[0]&0x0f != dataFrame {
		return frame
	}
	n := header
	if frame[0]&qosFrame != 0 {
		n += 2
	}
	if len(frame) < n || !bytes.HasPrefix(frame[n:], snap) {
		return frame
	}
	return append(make([]byte, etherAddrs), frame[n+len(snap):]...)
}

// track follows each TCP connection in a pcap, in the order each was first
// seen, dropping and counting those who does not know.
func track(r io.Reader, who Who) (order []*tracked, dropped int, err error) {
	pr, err := newPacketReader(r)
	if err != nil {
		return nil, 0, err
	}
	conns := map[tuple]*tracked{}
	droppedKeys := map[tuple]bool{}
	isns := map[tuple]uint32{} // the SYN that opened each
	for {
		data, ci, err := pr.ReadPacketData()
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		pkt := gopacket.NewPacket(data, pr.LinkType(), gopacket.NoCopy)
		tcp, _ := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
		nl := pkt.NetworkLayer()
		if tcp == nil || nl == nil {
			continue
		}
		srcIP, _ := netip.AddrFromSlice(nl.NetworkFlow().Src().Raw())
		dstIP, _ := netip.AddrFromSlice(nl.NetworkFlow().Dst().Raw())
		src := netip.AddrPortFrom(srcIP.Unmap(), uint16(tcp.SrcPort))
		dst := netip.AddrPortFrom(dstIP.Unmap(), uint16(tcp.DstPort))
		key := tuple{src, dst}
		if src.Port() > dst.Port() || (src.Port() == dst.Port() && src.Addr().Less(dst.Addr())) {
			key = tuple{dst, src}
		}
		if tcp.SYN && !tcp.ACK {
			// Docker reuses the addresses of exited containers, so two clients
			// can share an address and port. A repeated SYN is a retransmission.
			if isn, ok := isns[key]; !ok || isn != tcp.Seq {
				delete(conns, key)
				delete(droppedKeys, key)
				isns[key] = tcp.Seq
			}
		}
		if droppedKeys[key] {
			continue
		}
		t := conns[key]
		if t == nil {
			client, server := src, dst
			if tcp.SYN && tcp.ACK {
				client, server = dst, src
			} else if !tcp.SYN && src.Port() < dst.Port() {
				// No SYN seen: the probe port is the lower one.
				client, server = dst, src
			}
			name := client.Addr().String()
			if who != nil {
				n, ok := who(name, ci.Timestamp)
				if !ok {
					droppedKeys[key] = true
					dropped++
					continue
				}
				name = n
			}
			t = &tracked{name: name, client: client, server: server, conn: Conn{Start: ci.Timestamp, Close: "none"}}
			cs := &connState{}
			t.parsers[0] = tlsParser{dir: "c", conn: cs}
			t.parsers[1] = tlsParser{dir: "s", conn: cs}
			conns[key] = t
			order = append(order, t)
		}
		t.packet(src == t.client, tcp, ci.Timestamp)
	}
	return order, dropped, nil
}

func (t *tracked) packet(fromClient bool, tcp *layers.TCP, at time.Time) {
	d, dir := 1, "s"
	if fromClient {
		d, dir = 0, "c"
	}
	if tcp.SYN {
		t.streams[d].syn(tcp.Seq)
		return
	}
	ms := float64(at.Sub(t.conn.Start).Microseconds()) / 1000
	// A keep-alive probe repeats the last octet already acknowledged, with no
	// payload or a byte of it.
	if s := &t.streams[d]; s.started && len(tcp.Payload) <= 1 && !tcp.FIN && !tcp.RST && tcp.Seq == s.next-1 {
		t.conn.Events = append(t.conn.Events, Event{Dir: dir, Kind: "keepalive", At: ms})
		return
	}
	if len(tcp.Payload) > 0 {
		fresh, ready := t.streams[d].add(tcp.Seq, tcp.Payload)
		if fresh {
			t.conn.Events = append(t.conn.Events, Event{Dir: dir, Kind: "write", Len: len(tcp.Payload), At: ms})
		}
		if len(ready) > 0 {
			t.conn.Events = append(t.conn.Events, t.parsers[d].feed(ready)...)
		}
	}
	if (tcp.FIN || tcp.RST) && !t.finished[d] {
		t.finished[d] = true
		kind := "fin"
		if tcp.RST {
			kind = "rst"
		}
		t.conn.Events = append(t.conn.Events, Event{Dir: dir, Kind: kind, At: ms})
		if t.conn.Close == "none" {
			t.conn.Close = dir + "-" + kind
		}
	}
}
