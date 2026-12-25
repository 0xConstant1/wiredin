package transcript

import (
	"bytes"
	"io"
	"reflect"
	"slices"
	"testing"

	"github.com/google/gopacket/pcapgo"
)

func TestParseConnsKeepAlive(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8478}
	ch := record(22, hsMsg(1, 100))
	pkts := append(open(c, 0),
		pk{c, seg{fromClient: true, seq: 1, payload: ch, at: 1}},
		pk{c, seg{seq: 1, payload: record(23, make([]byte, 40)), at: 2}},
		// Probes repeat the last octet sent: the next sequence number less one.
		pk{c, seg{fromClient: true, seq: uint32(len(ch)), at: 45002}},
		pk{c, seg{fromClient: true, seq: uint32(len(ch)), payload: []byte{0}, at: 90002}},
		pk{c, seg{seq: 1 + 45, at: 90003}},
	)
	conns, err := ParseConns(writePcap(t, pkts))
	if err != nil {
		t.Fatal(err)
	}
	if len(conns) != 1 || conns[0].Client.String() != cliIP+":40000" || conns[0].Server.Port() != 8478 {
		t.Fatalf("conns: %+v", conns)
	}
	if got, want := keepAlives(conns[0].Events), []float64{45000, 90000}; !slices.Equal(got, want) {
		t.Errorf("keep-alives %v, want %v", got, want)
	}
	if got, want := keepAliveStep(keepAlives(conns[0].Events)), "tcp:keepalive after=45s every=45s"; got != want {
		t.Errorf("step %q, want %q", got, want)
	}
}

// TestParseConnsPcapng checks that the pcapng pktmon writes reads as tcpdump's pcap does.
func TestParseConnsPcapng(t *testing.T) {
	c := &conn{cliIP: cliIP, cliPort: 40000, srvPort: 8478}
	pcap := writePcap(t, append(open(c, 0), pk{c, seg{fromClient: true, seq: 1, payload: record(22, hsMsg(1, 100)), at: 1}}))
	want, err := ParseConns(bytes.NewReader(pcap.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewReader(pcap)
	if err != nil {
		t.Fatal(err)
	}
	var ng bytes.Buffer
	w, err := pcapgo.NewNgWriter(&ng, r.LinkType())
	if err != nil {
		t.Fatal(err)
	}
	for {
		data, ci, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		ci.InterfaceIndex = 0
		if err := w.WritePacket(ci, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	got, err := ParseConns(&ng)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(want) != 1 || got[0].Client != want[0].Client || !reflect.DeepEqual(got[0].Events, want[0].Events) {
		t.Errorf("pcapng gives %+v, pcap %+v", got, want)
	}
}

func TestFromWiFi(t *testing.T) {
	payload := []byte{0x08, 0x00, 0x45, 0x01}
	snap := []byte{0xaa, 0xaa, 3, 0, 0, 0}
	ethernet := append(make([]byte, 12), payload...)
	tests := []struct {
		name string
		give []byte
		want []byte
	}{
		{name: "data", give: slices.Concat([]byte{0x08, 1}, make([]byte, 22), snap, payload), want: ethernet},
		{name: "qos data", give: slices.Concat([]byte{0x88, 2}, make([]byte, 24), snap, payload), want: ethernet},
		{name: "ethernet", give: ethernet, want: ethernet},
		{name: "ethernet to a vendor's 08", give: append([]byte{0x08}, make([]byte, 40)...), want: append([]byte{0x08}, make([]byte, 40)...)},
		{name: "short", give: []byte{0x08, 1}, want: []byte{0x08, 1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fromWiFi(tt.give); !bytes.Equal(got, tt.want) {
				t.Errorf("fromWiFi = %x, want %x", got, tt.want)
			}
		})
	}
}

func TestRecordWrites(t *testing.T) {
	w := func(n int) Event { return Event{Dir: "c", Kind: "write", Len: n} }
	rec := func(typ, n int) Event { return Event{Dir: "c", Kind: "record", Type: typ, Len: n} }
	// TLS 1.3: the ClientHello; then CCS, Finished and two records in one
	// write; then a record split over two segments.
	tls13 := []Event{
		w(105), rec(22, 100), {Dir: "c", Kind: "hs", Type: 1},
		{Dir: "s", Kind: "write", Len: 500}, {Dir: "s", Kind: "record", Type: 22, Len: 495},
		w(6 + 58 + 75 + 45), {Dir: "c", Kind: "ccs"}, rec(23, 53), rec(23, 70), rec(23, 40),
		w(1000),
		w(1005), rec(23, 2000),
	}
	tests := []struct {
		name    string
		events  []Event
		records []int
		want    []int
	}{
		{name: "tls 1.3", events: tls13, records: []int{53, 23, 1983}, want: []int{2, 1}},
		{name: "padded", events: tls13, records: []int{37, 7, 1967}, want: []int{2, 1}},
		{name: "overhead differs", events: tls13, records: []int{53, 24, 1983}},
		{name: "more than the capture holds", events: tls13, records: []int{53, 23, 1983, 10}},
		{
			name:    "tls 1.2",
			events:  []Event{w(105), rec(22, 100), w(39), rec(23, 24+10), w(39), rec(23, 24+10)},
			records: []int{10, 10},
			want:    []int{1, 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := recordWrites(tt.records, tt.events); !slices.Equal(got, tt.want) {
				t.Errorf("writes %v, want %v", got, tt.want)
			}
		})
	}
}

func TestWriteSteps(t *testing.T) {
	frame := func(typ string, flags uint8, n int) ClientFrame {
		return ClientFrame{H2Frame: H2Frame{Type: typ, Flags: flags, Len: n}}
	}
	tests := []struct {
		name   string
		give   HTTPConn
		grants map[int]bool
		want   []string
	}{
		{
			name: "h2",
			give: HTTPConn{
				Frames: []ClientFrame{
					frame("SETTINGS", 0, 12), frame("WINDOW_UPDATE", 0, 4), frame("HEADERS", 0x5, 50),
					frame("SETTINGS", 0x1, 0), frame("DATA", 0, 100), frame("WINDOW_UPDATE", 0, 4),
					frame("PING", 0, 8), frame("DATA", 0x1, 20000),
				},
				// pre+settings+wu | headers+ack, data | refill | ping | a DATA frame over two records
				Records: []int{24 + 21 + 13, 59 + 9, 109, 13, 17, 16384, 20009 - 16384},
				Writes:  []int{1, 2, 1, 1, 2},
			},
			grants: map[int]bool{1: true},
			want:   []string{"c:w[pre+settings+wu]", "c:w[headers data]", "c:w[~ data]"},
		},
		{
			name: "h1",
			give: HTTPConn{
				Requests: []H1Request{
					{Head: "GET / HTTP/1.1\r\n\r\n"},
					{Head: "POST / HTTP/1.1\r\n\r\n", Body: "length", BodyLen: 10},
					{Head: "POST / HTTP/1.1\r\n\r\n", Body: "chunked", Chunks: []int{16}},
				},
				Records: []int{18, 19 + 10, 19, 4 + 16 + 2 + 5},
				Writes:  []int{1, 1, 2},
			},
			want: []string{"c:w[head]", "c:w[head+body]", "c:w[head body]"},
		},
		{
			name: "h1 long body",
			give: HTTPConn{
				Requests: []H1Request{
					{Head: "POST / HTTP/1.1\r\n\r\n", Body: "length", BodyLen: 70000},
					{Head: "GET / HTTP/1.1\r\n\r\n"},
				},
				Records: []int{19, 16384, 16384, 16384, 16384, 4464, 18},
				Writes:  []int{1, 3, 2, 1},
			},
			want: []string{"c:w[head]", "c:w[head]"},
		},
		{
			name: "h2 long body",
			give: HTTPConn{
				Frames: []ClientFrame{
					frame("SETTINGS", 0, 12), frame("HEADERS", 0x4, 50), frame("DATA", 0, 60000),
					frame("DATA", 0, 6000), frame("DATA", 0x1, 1), frame("RST_STREAM", 0, 4),
				},
				Records: []int{24 + 21 + 59, 16384, 60009 - 16384, 6009, 10, 13},
				Writes:  []int{1, 2, 1, 1, 1},
			},
			want: []string{"c:w[pre+settings+headers]", "c:w[rst]"},
		},
		{name: "no capture", give: HTTPConn{Requests: []H1Request{{Head: "GET / HTTP/1.1\r\n\r\n"}}, Records: []int{18}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := writeSteps(tt.give, tt.grants); !slices.Equal(got, tt.want) {
				t.Errorf("steps %q, want %q", got, tt.want)
			}
		})
	}
}
