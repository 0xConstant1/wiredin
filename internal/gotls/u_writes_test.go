package tls

import (
	stdtls "crypto/tls"
	"net"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

// uWriteLog records the record content types of each Write.
type uWriteLog struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *uWriteLog) Write(b []byte) (int, error) {
	var types []byte
	for r := b; len(r) >= 5; r = r[5+(int(r[3])<<8|int(r[4])):] {
		types = append(types, r[0])
	}
	c.mu.Lock()
	c.writes = append(c.writes, types)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// dialWrites handshakes with spec as stack and returns the handshake's writes.
func dialWrites(t *testing.T, p *testpeer.Peer, spec *ClientHelloSpec, stack Stack) [][]byte {
	t.Helper()
	nc, err := net.Dial("tcp", p.Addr)
	if err != nil {
		t.Fatal(err)
	}
	wl := &uWriteLog{Conn: nc}
	c := UClientWithStack(wl, peerConfig(p, spec), spec, stack)
	if err := c.Handshake(); err != nil {
		nc.Close()
		t.Fatal(err)
	}
	wl.mu.Lock()
	writes := slices.Clone(wl.writes)
	wl.mu.Unlock()
	echo(t, c)
	return writes
}

func TestWriteShaping(t *testing.T) {
	plain := testpeer.Start(t, nil)
	retry := testpeer.Start(t, func(c *stdtls.Config) { c.CurvePreferences = []stdtls.CurveID{stdtls.CurveP256} })
	hrrSpec := func() *ClientHelloSpec {
		return sharesSpec([]stdtls.CurveID{stdtls.X25519, stdtls.CurveP256}, []stdtls.CurveID{stdtls.X25519})
	}
	type w = [][]byte
	for _, c := range []struct {
		name  string
		peer  *testpeer.Peer
		spec  func() *ClientHelloSpec
		stack Stack
		want  w
	}{
		{"TLS 1.3, Go", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS13) }, Stack{}, w{{22}, {20, 23}}},
		{"TLS 1.3, OpenSSL3", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS13) }, OpenSSL3(), w{{22}, {20, 23}}},
		{"TLS 1.3, SunJSSE25", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS13) }, SunJSSE25(), w{{22}, {20}, {23}}},
		{"HRR, Go", retry, hrrSpec, Stack{}, w{{22}, {20}, {22}, {23}}},
		{"HRR, OpenSSL3", retry, hrrSpec, OpenSSL3(), w{{22}, {20, 22}, {23}}},
		{"HRR, SunJSSE25", retry, hrrSpec, SunJSSE25(), w{{22}, {22}, {20}, {23}}},
		{"TLS 1.3, BoringSSL", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS13) }, BoringSSL(), w{{22}, {20, 23}}},
		{"HRR, BoringSSL", retry, hrrSpec, BoringSSL(), w{{22}, {20, 22}, {23}}},
		{"TLS 1.3, NSS", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS13) }, NSS(), w{{22}, {20, 23}}},
		{"TLS 1.2, Go", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS12) }, Stack{}, w{{22}, {22, 20, 22}}},
		{"TLS 1.2, OpenSSL3", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS12) }, OpenSSL3(), w{{22}, {22, 20, 22}}},
		{"TLS 1.2, SunJSSE25", plain, func() *ClientHelloSpec { return handshakeSpec(t, VersionTLS12) }, SunJSSE25(), w{{22}, {22}, {20, 22}}},
	} {
		if got := dialWrites(t, c.peer, c.spec(), c.stack); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: writes %v, want %v", c.name, got, c.want)
		}
	}
}

// TestResumedWriteShaping: the JDK writes the ChangeCipherSpec of a TLS 1.2
// resumption apart from its Finished.
func TestResumedWriteShaping(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.MaxVersion = stdtls.VersionTLS12 })
	jdk := SunJSSE25()
	jdk.TicketLifetime = false // Go's server gives none
	for _, c := range []struct {
		name  string
		stack Stack
		want  [][]byte
	}{
		{"Go", Stack{}, [][]byte{{22}, {20, 22}}},
		{"SunJSSE25", jdk, [][]byte{{22}, {20}, {22}}},
	} {
		spec := handshakeSpec(t, VersionTLS12)
		spec.Extensions = append(spec.Extensions, &SessionTicketExtension{})
		config := peerConfig(p, spec)
		config.ClientSessionCache = NewLRUClientSessionCache(1)
		var writes [][]byte
		for i := range 2 {
			nc, err := net.Dial("tcp", p.Addr)
			if err != nil {
				t.Fatal(err)
			}
			wl := &uWriteLog{Conn: nc}
			conn := UClientWithStack(wl, config, spec, c.stack)
			if err := conn.Handshake(); err != nil {
				nc.Close()
				t.Fatal(err)
			}
			if resumed := conn.ConnectionState().DidResume; resumed != (i == 1) {
				t.Fatalf("%s: connection %d resumed %v", c.name, i, resumed)
			}
			writes = slices.Clone(wl.writes)
			echo(t, conn)
		}
		if !reflect.DeepEqual(writes, c.want) {
			t.Errorf("%s: resumption writes %v, want %v", c.name, writes, c.want)
		}
	}
}

// uNoDelayLog is a uWriteLog whose Nagle's algorithm can be set.
type uNoDelayLog struct {
	*uWriteLog
	noDelay []bool
}

func (c *uNoDelayLog) SetNoDelay(v bool) error {
	c.noDelay = append(c.noDelay, v)
	return nil
}

// TestNagle: a stack that leaves Nagle's algorithm on turns it on, and writes
// the TLS 1.2 ChangeCipherSpec and Finished apart for it to join. Others leave
// the socket alone.
func TestNagle(t *testing.T) {
	p := testpeer.Start(t, func(c *stdtls.Config) { c.MaxVersion = stdtls.VersionTLS12 })
	for _, c := range []struct {
		name    string
		stack   Stack
		noDelay []bool
		want    [][]byte
	}{
		{"SunJSSE25", SunJSSE25(), []bool{false}, [][]byte{{22}, {22}, {20}, {22}}},
		{"OpenSSL3", OpenSSL3(), nil, [][]byte{{22}, {22, 20, 22}}},
	} {
		nc, err := net.Dial("tcp", p.Addr)
		if err != nil {
			t.Fatal(err)
		}
		log := &uNoDelayLog{uWriteLog: &uWriteLog{Conn: nc}}
		spec := handshakeSpec(t, VersionTLS12)
		conn := UClientWithStack(log, peerConfig(p, spec), spec, c.stack)
		if err := conn.Handshake(); err != nil {
			nc.Close()
			t.Fatal(err)
		}
		if !slices.Equal(log.noDelay, c.noDelay) {
			t.Errorf("%s: SetNoDelay calls %v, want %v", c.name, log.noDelay, c.noDelay)
		}
		if !reflect.DeepEqual(log.writes, c.want) {
			t.Errorf("%s: writes %v, want %v", c.name, log.writes, c.want)
		}
		echo(t, conn)
	}
}

// TestTicketLifetime: the JDK keeps no TLS 1.2 ticket without a lifetime of at
// most seven days, so it does not resume with a Go server.
func TestTicketLifetime(t *testing.T) {
	jdk := &Conn{u: &uState{stack: SunJSSE25()}}
	for seconds, drops := range map[uint32]bool{0: true, 1: false, 604800: false, 604801: true, 1<<32 - 1: true} {
		if got := jdk.uDropsTicket(seconds); got != drops {
			t.Errorf("lifetime %d dropped %v, want %v", seconds, got, drops)
		}
	}
	p := testpeer.Start(t, func(c *stdtls.Config) { c.MaxVersion = stdtls.VersionTLS12 })
	spec := handshakeSpec(t, VersionTLS12)
	spec.Extensions = append(spec.Extensions, &SessionTicketExtension{})
	config := peerConfig(p, spec)
	config.ClientSessionCache = NewLRUClientSessionCache(1)
	for i := range 2 {
		nc, err := net.Dial("tcp", p.Addr)
		if err != nil {
			t.Fatal(err)
		}
		conn := UClientWithStack(nc, config, spec, SunJSSE25())
		if err := conn.Handshake(); err != nil {
			nc.Close()
			t.Fatal(err)
		}
		if conn.ConnectionState().DidResume {
			t.Errorf("connection %d resumed", i)
		}
		echo(t, conn)
	}
}
