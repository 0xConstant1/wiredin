package transcript

import (
	"bytes"
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

const (
	cliIP = "10.0.0.2"
	srvIP = "10.0.0.9"
)

type seg struct {
	fromClient bool
	syn, fin   bool
	rst        bool
	seq        uint32 // relative to the side's ISN; the SYN uses 0
	isn        uint32 // added to seq
	payload    []byte
	at         int // milliseconds
}

type conn struct {
	cliIP   string
	cliPort uint16
	srvPort uint16
	segs    []seg
}

func writePcap(t *testing.T, packets []struct {
	c *conn
	s seg
}) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	for _, p := range packets {
		c, s := p.c, p.s
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP(c.cliIP), DstIP: net.ParseIP(srvIP)}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(c.cliPort), DstPort: layers.TCPPort(c.srvPort), Seq: 1000 + s.isn + s.seq, SYN: s.syn, FIN: s.fin, RST: s.rst, ACK: !s.syn || !s.fromClient, Window: 65535}
		if !s.fromClient {
			ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
			tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
			tcp.Seq = 5000 + s.seq
		}
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		out := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(s.payload)); err != nil {
			t.Fatal(err)
		}
		b := out.Bytes()
		ci := gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(s.at) * time.Millisecond), CaptureLength: len(b), Length: len(b)}
		if err := w.WritePacket(ci, b); err != nil {
			t.Fatal(err)
		}
	}
	return &buf
}

// record builds a TLS record.
func record(typ byte, body []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

// hsMsg builds a handshake message with an n-byte body.
func hsMsg(typ byte, n int) []byte {
	return append([]byte{typ, byte(n >> 16), byte(n >> 8), byte(n)}, make([]byte, n)...)
}

type pk = struct {
	c *conn
	s seg
}

// handshake opens c and returns its SYN/SYN-ACK packets at time at.
func open(c *conn, at int) []pk {
	return []pk{
		{c, seg{fromClient: true, syn: true, at: at}},
		{c, seg{syn: true, at: at}},
	}
}

func kinds(evs []Event) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Dir+":"+e.Kind)
	}
	return out
}

func parse(t *testing.T, buf *bytes.Buffer, ips map[string]string) ([]Transcript, int) {
	t.Helper()
	ts, dropped, err := Parse(buf, ByIP(ips))
	if err != nil {
		t.Fatal(err)
	}
	return ts, dropped
}

var lab = map[string]string{cliIP: "dotnet"}

func TestHandshakeEvents(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	ch := record(22, hsMsg(1, 100))
	flight := append(record(22, hsMsg(2, 70)), record(22, hsMsg(11, 300))...)
	pkts := append(open(c, 0),
		pk{c, seg{fromClient: true, seq: 1, payload: ch, at: 1}},
		pk{c, seg{seq: 1, payload: flight, at: 2}},
	)
	ts, _ := parse(t, writePcap(t, pkts), lab)
	if len(ts) != 1 || ts[0].Client != "dotnet" || ts[0].Port != 8441 || len(ts[0].Conns) != 1 {
		t.Fatalf("transcripts: %+v", ts)
	}
	evs := ts[0].Conns[0].Events
	want := []string{"c:write", "c:record", "c:hs", "s:write", "s:record", "s:hs", "s:record", "s:hs"}
	if got := kinds(evs); !equal(got, want) {
		t.Fatalf("kinds = %v, want %v", got, want)
	}
	if evs[0].Len != len(ch) || evs[1].Type != 22 || evs[2].Type != 1 || evs[5].Type != 2 || evs[7].Type != 11 {
		t.Fatalf("events: %+v", evs)
	}
}

func TestCleartextAlert(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8464}
	pkts := append(open(c, 0), pk{c, seg{fromClient: true, seq: 1, payload: record(21, []byte{2, 40}), at: 1}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	evs := ts[0].Conns[0].Events
	if len(evs) != 2 || evs[1] != (Event{Dir: "c", Kind: "alert", Level: 2, Type: 40}) {
		t.Fatalf("events: %+v", evs)
	}
}

func TestEncryptedAfterCCS(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8454}
	data := append(record(20, []byte{1}), record(22, make([]byte, 40))...)
	data = append(data, record(21, []byte{1, 2, 3, 4, 5, 6})...)
	pkts := append(open(c, 0), pk{c, seg{fromClient: true, seq: 1, payload: data, at: 1}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	want := []string{"c:write", "c:ccs", "c:enc", "c:enc"}
	evs := ts[0].Conns[0].Events
	if got := kinds(evs); !equal(got, want) || evs[2].Type != 22 || evs[3].Type != 21 {
		t.Fatalf("events: %+v", evs)
	}
}

func TestReassemblyOutOfOrder(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	ch := record(22, hsMsg(1, 296)) // 305 bytes
	p1, p2, p3 := ch[:100], ch[100:200], ch[200:]
	pkts := append(open(c, 0),
		pk{c, seg{fromClient: true, seq: 1, payload: p1, at: 1}},
		pk{c, seg{fromClient: true, seq: 201, payload: p3, at: 2}},
		pk{c, seg{fromClient: true, seq: 101, payload: p2, at: 3}},
		pk{c, seg{fromClient: true, seq: 101, payload: p2, at: 4}}, // retransmit
	)
	ts, _ := parse(t, writePcap(t, pkts), lab)
	want := []string{"c:write", "c:write", "c:write", "c:record", "c:hs"}
	evs := ts[0].Conns[0].Events
	if got := kinds(evs); !equal(got, want) || evs[4].Type != 1 {
		t.Fatalf("events: %+v", evs)
	}
}

func TestHandshakeSpansRecords(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	cert := hsMsg(11, 50)
	data := append(record(22, cert[:20]), record(22, cert[20:])...)
	pkts := append(open(c, 0), pk{c, seg{seq: 1, payload: data, at: 1}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	want := []string{"s:write", "s:record", "s:record", "s:hs"}
	if got := kinds(ts[0].Conns[0].Events); !equal(got, want) {
		t.Fatalf("kinds = %v", got)
	}
}

func TestUnknownIPDropped(t *testing.T) {
	a := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	b := &conn{cliIP: "10.0.0.77", cliPort: 40001, srvPort: 8441}
	pkts := append(open(a, 0), open(b, 1)...)
	ts, dropped := parse(t, writePcap(t, pkts), lab)
	if len(ts) != 1 || dropped != 1 {
		t.Fatalf("transcripts %d dropped %d", len(ts), dropped)
	}
}

func TestConnOrder(t *testing.T) {
	a := &conn{cliIP: cliIP, cliPort: 40001, srvPort: 8463}
	b := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8463}
	pkts := append(open(b, 0), open(a, 5)...)
	pkts = append(pkts, pk{a, seg{fromClient: true, seq: 1, payload: record(21, []byte{1, 0}), at: 6}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	cs := ts[0].Conns
	if len(cs) != 2 || len(cs[0].Events) != 0 || len(cs[1].Events) != 2 || !cs[0].Start.Before(cs[1].Start) {
		t.Fatalf("conns: %+v", cs)
	}
}

func TestTruncatedCapture(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	pkts := append(open(c, 0), pk{c, seg{fromClient: true, seq: 1, payload: record(22, hsMsg(1, 10))[:7], at: 1}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	cn := ts[0].Conns[0]
	if cn.Close != "none" || !equal(kinds(cn.Events), []string{"c:write"}) {
		t.Fatalf("conn: %+v", cn)
	}
}

func TestCloseKinds(t *testing.T) {
	a := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	b := &conn{cliIP: cliIP, cliPort: 40001, srvPort: 8441}
	pkts := append(open(a, 0), open(b, 1)...)
	pkts = append(pkts,
		pk{a, seg{fromClient: true, fin: true, seq: 1, at: 2}},
		pk{a, seg{fin: true, seq: 1, at: 3}},
		pk{b, seg{rst: true, seq: 1, at: 4}},
	)
	ts, _ := parse(t, writePcap(t, pkts), lab)
	cs := ts[0].Conns
	if cs[0].Close != "c-fin" || cs[1].Close != "s-rst" {
		t.Fatalf("closes %q %q", cs[0].Close, cs[1].Close)
	}
	if got := kinds(cs[0].Events); !equal(got, []string{"c:fin", "s:fin"}) {
		t.Fatalf("kinds = %v", got)
	}
}

func TestRealControlCurl(t *testing.T) {
	f, err := os.Open("testdata/control-curl.pcap")
	if err != nil {
		t.Skip("fixture not captured yet:", err)
	}
	defer f.Close()
	ts, _, err := Parse(f, nil) // nil: keep every client, named by IP
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 {
		t.Fatalf("%d transcripts", len(ts))
	}
	evs := ts[0].Conns[0].Events
	if kinds(evs[:3])[0] != "c:write" || evs[1] != (Event{Dir: "c", Kind: "record", Type: 22, Len: evs[1].Len}) || evs[2] != (Event{Dir: "c", Kind: "hs", Type: 1}) {
		t.Fatalf("first events: %+v", evs[:3])
	}
	sawApp := false
	for _, e := range evs {
		if e.Dir == "s" && e.Kind == "record" && e.Type == 23 {
			sawApp = true
		}
	}
	if !sawApp || ts[0].Conns[0].Close == "none" {
		t.Fatalf("app data %v close %q", sawApp, ts[0].Conns[0].Close)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// serverHello builds a ServerHello body; tls13 adds supported_versions 0x0304.
func serverHello(tls13 bool) []byte {
	b := append([]byte{3, 3}, make([]byte, 32)...)
	b = append(b, 0, 0x13, 0x01, 0)
	var ext []byte
	if tls13 {
		ext = []byte{0, 43, 0, 2, 3, 4}
	}
	b = append(b, byte(len(ext)>>8), byte(len(ext)))
	b = append(b, ext...)
	return append([]byte{2, 0, byte(len(b) >> 8), byte(len(b))}, b...)
}

func TestTLS13CCSDoesNotEncrypt(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8442}
	ch := record(22, hsMsg(1, 100))
	hrr := append(record(22, serverHello(true)), record(20, []byte{1})...)
	second := append(record(20, []byte{1}), record(22, hsMsg(1, 120))...)
	pkts := append(open(c, 0),
		pk{c, seg{fromClient: true, seq: 1, payload: ch, at: 1}},
		pk{c, seg{seq: 1, payload: hrr, at: 2}},
		pk{c, seg{fromClient: true, seq: 1 + uint32(len(ch)), payload: second, at: 3}},
	)
	ts, _ := parse(t, writePcap(t, pkts), lab)
	want := []string{"c:write", "c:record", "c:hs", "s:write", "s:record", "s:hs", "s:ccs", "c:write", "c:ccs", "c:record", "c:hs"}
	if got := kinds(ts[0].Conns[0].Events); !equal(got, want) {
		t.Fatalf("kinds = %v", got)
	}
}

func TestTLS12CCSEncrypts(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8444}
	flight := append(record(22, serverHello(false)), record(20, []byte{1})...)
	flight = append(flight, record(22, make([]byte, 40))...)
	pkts := append(open(c, 0), pk{c, seg{seq: 1, payload: flight, at: 1}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	want := []string{"s:write", "s:record", "s:hs", "s:ccs", "s:enc"}
	if got := kinds(ts[0].Conns[0].Events); !equal(got, want) {
		t.Fatalf("kinds = %v", got)
	}
}

func TestCloseTimes(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	pkts := append(open(c, 0),
		pk{c, seg{fromClient: true, seq: 1, payload: record(21, []byte{1, 0}), at: 100}},
		pk{c, seg{fromClient: true, fin: true, seq: 8, at: 250}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	evs := ts[0].Conns[0].Events
	if len(evs) != 3 || evs[0].At != 100 || evs[2].At != 250 {
		t.Fatalf("events: %+v", evs)
	}
}

func TestPortReuse(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	alert := record(21, []byte{1, 0})
	pkts := append(open(c, 0),
		pk{c, seg{fromClient: true, syn: true, at: 1}}, // retransmitted
		pk{c, seg{fromClient: true, seq: 1, payload: alert, at: 100}},
		pk{c, seg{fromClient: true, syn: true, isn: 9000, at: 60000}},
		pk{c, seg{fromClient: true, isn: 9000, seq: 1, payload: alert, at: 60100}})
	ts, _ := parse(t, writePcap(t, pkts), lab)
	if len(ts) != 1 || len(ts[0].Conns) != 2 {
		t.Fatalf("transcripts %+v, want one of two connections", ts)
	}
	for i, conn := range ts[0].Conns {
		if len(conn.Events) != 2 || conn.Events[0].At != 100 {
			t.Errorf("connection %d: events %+v", i, conn.Events)
		}
	}
}

func TestAttributionByTime(t *testing.T) {
	a := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8441}
	b := &conn{cliIP: cliIP, cliPort: 40001, srvPort: 8441}
	pkts := append(open(a, 0), open(b, 5000)...)
	base := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	who := func(ip string, at time.Time) (string, bool) {
		if ip != cliIP {
			return "", false
		}
		if at.Before(base.Add(time.Second)) {
			return "first", true
		}
		return "second", true
	}
	ts, dropped, err := Parse(writePcap(t, pkts), who)
	if err != nil || dropped != 0 || len(ts) != 2 || ts[0].Client != "first" || ts[1].Client != "second" {
		t.Fatalf("transcripts %+v dropped %d err %v", ts, dropped, err)
	}
}
