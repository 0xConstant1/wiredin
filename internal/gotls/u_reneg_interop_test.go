package tls

import (
	"bufio"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// renegotiate has s renegotiate while c is reading, then send it a line.
// The line waits for the second handshake: s_server would otherwise send it
// between HelloRequest and ServerHello, which Go's record layer rejects.
func renegotiate(t *testing.T, s *dockerServer, r *bufio.Reader) {
	t.Helper()
	s.send(t, "r")
	if !s.log.waitFor("HelloRequest") {
		t.Fatal("s_server sent no HelloRequest")
	}
	line := make(chan string, 1)
	go func() {
		l, err := r.ReadString('\n')
		if err != nil {
			l = err.Error()
		}
		line <- l
	}()
	for deadline := time.Now().Add(20 * time.Second); strings.Count(s.log.String(), ", Finished") < 4; time.Sleep(20 * time.Millisecond) {
		select {
		case l := <-line:
			t.Fatalf("read %q before the renegotiation finished", l)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the renegotiation did not finish")
		}
	}
	s.send(t, "from-server")
	if l := <-line; l != "from-server\n" {
		t.Fatalf("read %q", l)
	}
}

// renegotiateInterleaved has s send a HelloRequest and then "headers" before
// c reads either, as lab port 8466 does, then "body" once the renegotiation
// is done. It returns the lines c read, or the error that stopped it.
func renegotiateInterleaved(t *testing.T, s *dockerServer, r *bufio.Reader) ([]string, error) {
	t.Helper()
	s.send(t, "r")
	if !s.log.waitFor("HelloRequest") {
		t.Fatal("s_server sent no HelloRequest")
	}
	n := strings.Count(s.log.String(), ">>> ")
	s.send(t, "headers")
	for deadline := time.Now().Add(10 * time.Second); strings.Count(s.log.String(), ">>> ") == n; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("s_server did not write the headers")
		}
	}
	var lines []string
	l, err := r.ReadString('\n')
	if err != nil {
		return lines, err
	}
	lines = append(lines, l)
	for deadline := time.Now().Add(20 * time.Second); strings.Count(s.log.String(), ", Finished") < 4; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the renegotiation did not finish")
		}
	}
	s.send(t, "body")
	l, err = r.ReadString('\n')
	if err != nil {
		return lines, err
	}
	return append(lines, l), nil
}

func TestRenegInterleavedAppData(t *testing.T) {
	for _, m := range []struct {
		name  string
		stack Stack
		alert string // "": the renegotiation succeeds
	}{{"OpenSSL3", OpenSSL3(), ""}, {"SunJSSE25", SunJSSE25(), ""}, {"NSS", NSS(), ""},
		{"dotNet", dotNetLike(), "unexpected_message"}, {"BoringSSL", BoringSSL(), "unexpected_message"}, {"Go", Stack{}, "unexpected_message"}} {
		t.Run(m.name, func(t *testing.T) {
			s := dockerOpenSSLServer(t, "-tls1_2")
			c, r := dialDocker(t, s, renegSpec(t), m.stack, &Config{Renegotiation: RenegotiateFreelyAsClient, ClientSessionCache: NewLRUClientSessionCache(4)})
			if err := exchange(t, s, c, r, "before-reneg"); err != nil {
				t.Fatal(err)
			}
			lines, err := renegotiateInterleaved(t, s, r)
			if m.alert != "" {
				if err == nil {
					t.Fatalf("read %q through an interleaved renegotiation", lines)
				}
				if !s.log.waitFor(m.alert) {
					t.Fatalf("%v; no %s reached s_server:\n%s", err, m.alert, s.log)
				}
				if m.name == "dotNet" && serverHellos(s.log.String(), m.alert) < 2 {
					t.Errorf("the client closed before the server answered its renegotiation hello:\n%s", s.log)
				}
				return
			}
			if err != nil {
				t.Fatalf("after %q: %v", lines, err)
			}
			if !slices.Equal(lines, []string{"headers\n", "body\n"}) {
				t.Errorf("read %q", lines)
			}
			if c.handshakes != 2 {
				t.Errorf("%d handshakes", c.handshakes)
			}
		})
	}
}

// serverHellos counts the ServerHellos s_server sent before the line with until.
func serverHellos(log, until string) int {
	n := 0
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, until) {
			break
		}
		if strings.HasPrefix(l, ">>> ") && strings.HasSuffix(strings.TrimSpace(l), ", ServerHello") {
			n++
		}
	}
	return n
}

func renegSpec(t *testing.T) *ClientHelloSpec {
	spec := handshakeSpec(t, VersionTLS12)
	spec.Extensions = append(spec.Extensions, &SessionTicketExtension{})
	return spec
}

func TestRenegotiationInterop(t *testing.T) {
	for _, m := range []struct {
		name  string
		stack Stack
	}{{"OpenSSL3", OpenSSL3()}, {"SunJSSE25", SunJSSE25()}} {
		for _, flags := range [][]string{nil, {"-no_ticket"}} {
			t.Run(m.name+" "+strings.Join(append([]string{"tickets"}, flags...), " "), func(t *testing.T) {
				s := dockerOpenSSLServer(t, append([]string{"-tls1_2"}, flags...)...)
				c, r := dialDocker(t, s, renegSpec(t), m.stack, &Config{ClientSessionCache: NewLRUClientSessionCache(4)})
				if err := exchange(t, s, c, r, "before-reneg"); err != nil {
					t.Fatal(err)
				}
				renegotiate(t, s, r)
				if _, err := io.WriteString(c, "after-reneg\n"); err != nil {
					t.Fatal(err)
				}
				if !s.log.waitFor("after-reneg") {
					t.Fatal("s_server never got after-reneg")
				}
				if c.handshakes != 2 {
					t.Errorf("%d handshakes", c.handshakes)
				}
				if !c.didResume {
					t.Error("the renegotiation did not resume the live session")
				}
			})
		}
	}
}

// TestBrowserRenegotiation: browsers renegotiate with a full handshake,
// offering no session.
func TestBrowserRenegotiation(t *testing.T) {
	for _, m := range []struct {
		name  string
		stack Stack
	}{{"BoringSSL", BoringSSL()}, {"NSS", NSS()}} {
		t.Run(m.name, func(t *testing.T) {
			s := dockerOpenSSLServer(t, "-tls1_2")
			spec := handshakeSpec(t, VersionTLS13)
			spec.Extensions = append(spec.Extensions, &SessionTicketExtension{})
			c, r := dialDocker(t, s, spec, m.stack, &Config{ClientSessionCache: NewLRUClientSessionCache(4)})
			if err := exchange(t, s, c, r, "before-reneg"); err != nil {
				t.Fatal(err)
			}
			renegotiate(t, s, r)
			if _, err := io.WriteString(c, "after-reneg\n"); err != nil {
				t.Fatal(err)
			}
			if !s.log.waitFor("after-reneg") {
				t.Fatal("s_server never got after-reneg")
			}
			if c.handshakes != 2 || c.didResume {
				t.Errorf("%d handshakes, resumed %v", c.handshakes, c.didResume)
			}
		})
	}
}

func TestRenegotiationRefusedByDefault(t *testing.T) {
	s := dockerOpenSSLServer(t, "-tls1_2")
	c, r := dialDocker(t, s, renegSpec(t), Stack{}, &Config{ClientSessionCache: NewLRUClientSessionCache(4)})
	if err := exchange(t, s, c, r, "before-reneg"); err != nil {
		t.Fatal(err)
	}
	s.send(t, "r")
	if !s.log.waitFor("HelloRequest") {
		t.Fatal("s_server sent no HelloRequest")
	}
	s.send(t, "from-server")
	if _, err := r.ReadString('\n'); err == nil {
		t.Fatal("a Go-stack client renegotiated with Config.Renegotiation unset")
	}
	if !s.log.waitFor("no_renegotiation") {
		t.Fatal("no no_renegotiation alert reached s_server")
	}
}

func TestRenegKeepsALPN(t *testing.T) {
	s := dockerOpenSSLServer(t, "-tls1_2", "-alpn", "h2")
	c, r := dialDocker(t, s, renegSpec(t), OpenSSL3(), &Config{ClientSessionCache: NewLRUClientSessionCache(4)})
	if err := exchange(t, s, c, r, "before-reneg"); err != nil {
		t.Fatal(err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("first handshake negotiated %q", p)
	}
	renegotiate(t, s, r)
	if p := c.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Errorf("after the renegotiation NegotiatedProtocol is %q, want h2", p)
	}
}

func TestRenegWithoutRenegotiationInfo(t *testing.T) {
	s := dockerOpenSSLServer(t, "-tls1_2", "-legacy_renegotiation")
	spec := renegSpec(t)
	spec.Extensions = slices.DeleteFunc(spec.Extensions, func(e Extension) bool {
		_, ok := e.(*RenegotiationInfoExtension)
		return ok
	})
	c, r := dialDocker(t, s, spec, OpenSSL3(), &Config{ClientSessionCache: NewLRUClientSessionCache(4)})
	if err := exchange(t, s, c, r, "before-reneg"); err != nil {
		t.Fatal(err)
	}
	s.send(t, "r")
	if !s.log.waitFor("HelloRequest") {
		t.Fatal("s_server sent no HelloRequest")
	}
	// OpenSSL's server gives up on a client that declines; OpenSSL's client
	// declines with this warning, not with a fatal error of its own.
	go r.ReadString('\n')
	if !s.log.waitFor("warning no_renegotiation") {
		t.Error("no no_renegotiation warning reached s_server")
	}
	if c.handshakes != 1 {
		t.Errorf("%d handshakes", c.handshakes)
	}
}
