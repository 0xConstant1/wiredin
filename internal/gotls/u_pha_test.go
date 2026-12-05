package tls

import (
	"bytes"
	"crypto/sha256"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

// certRequest is a TLS 1.3 CertificateRequest with context and extension IDs
// (signature_algorithms gets a body).
func certRequest(context []byte, exts ...uint16) []byte {
	var b cryptobyte.Builder
	b.AddUint8(typeCertificateRequest)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(context) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, id := range exts {
				b.AddUint16(id)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					if id == extensionSignatureAlgorithms {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(uint16(PSSWithSHA256)) })
					}
				})
			}
		})
	})
	return b.BytesOrPanic()
}

// phaConn is a TLS 1.3 client Conn past its handshake with req buffered,
// whose writes land in the returned recorder.
func phaConn(t *testing.T, offered bool, req []byte) (*Conn, *uRecordingConn) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, err := server.Read(buf); err != nil {
				return
			}
		}
	}()
	rc := &uRecordingConn{Conn: client}
	c := &Conn{conn: rc, isClient: true, vers: VersionTLS13, config: &Config{}, u: &uState{}}
	c.out.trafficSecret = bytes.Repeat([]byte{1}, 32)
	if offered {
		tr := sha256.New()
		tr.Write([]byte("handshake so far"))
		c.u.pha = &uPHA{suite: cipherSuiteTLS13ByID(TLS_AES_128_GCM_SHA256), transcript: tr}
	}
	c.hand.Write(req)
	return c, rc
}

func TestPHAAnswer(t *testing.T) {
	req := certRequest([]byte{7}, extensionSignatureAlgorithms)
	c, rc := phaConn(t, true, req)
	ok, err := c.uPostHandshakeAuth()
	if !ok || err != nil {
		t.Fatalf("ok %v, err %v", ok, err)
	}
	cert := []byte{typeCertificate, 0, 0, 5, 1, 7, 0, 0, 0}
	tr := sha256.New()
	tr.Write([]byte("handshake so far"))
	tr.Write(req)
	tr.Write(cert)
	fin, _ := (&finishedMsg{verifyData: cipherSuiteTLS13ByID(TLS_AES_128_GCM_SHA256).finishedHash(c.out.trafficSecret, tr)}).marshal()
	got := rc.hellos()
	if len(got) != 1 || !bytes.Equal(got[0], append(cert, fin...)) {
		t.Fatalf("wrote %x, want %x", got, append(cert, fin...))
	}
}

func TestPHAMalformedRequests(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  []byte
		want alert
	}{
		{"empty context", certRequest(nil, extensionSignatureAlgorithms), alertDecodeError},
		{"no signature_algorithms", certRequest([]byte{7}, extensionCertificateAuthorities), alertMissingExtension},
		{"duplicate extension", certRequest([]byte{7}, extensionSignatureAlgorithms, extensionSignatureAlgorithms), alertDecodeError},
	} {
		c, rc := phaConn(t, true, tc.req)
		if ok, err := c.uPostHandshakeAuth(); !ok || err == nil {
			t.Errorf("%s: ok %v, err %v", tc.name, ok, err)
			continue
		}
		rc.mu.Lock()
		out := rc.out
		rc.mu.Unlock()
		if len(out) != 7 || out[0] != byte(recordTypeAlert) || alert(out[6]) != tc.want {
			t.Errorf("%s: wrote %x, want alert %v", tc.name, out, tc.want)
		}
	}
}

func TestPHANotOffered(t *testing.T) {
	c, rc := phaConn(t, false, certRequest(nil, extensionSignatureAlgorithms))
	if ok, _ := c.uPostHandshakeAuth(); ok {
		t.Fatal("answered a CertificateRequest the hello did not ask for")
	}
	if err := c.handlePostHandshakeMessage(); err == nil {
		t.Fatal("Go accepted a post-handshake CertificateRequest")
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.out) != 7 || alert(rc.out[6]) != alertUnexpectedMessage {
		t.Fatalf("wrote %x, want unexpected_message", rc.out)
	}
}

func TestPHAInterop(t *testing.T) {
	s := dockerOpenSSLServer(t, "-tls1_3")
	spec := handshakeSpec(t, VersionTLS13)
	spec.Extensions = append(spec.Extensions, &PostHandshakeAuthExtension{})
	c, r := dialDocker(t, s, spec, Stack{}, nil)
	if err := exchange(t, s, c, r, "before-pha"); err != nil {
		t.Fatal(err)
	}
	s.send(t, "c")
	if !s.log.waitFor("CertificateRequest") {
		t.Fatal("s_server sent no CertificateRequest")
	}
	if err := exchange(t, s, c, r, "after-pha"); err != nil {
		t.Fatal(err)
	}
	log := s.log.String()
	tail := log[strings.Index(log, "CertificateRequest"):]
	if !strings.Contains(tail, "<<< TLS 1.3, Handshake") || !strings.Contains(tail, "Finished") || strings.Contains(strings.ToLower(tail), "alert") {
		t.Fatalf("s_server did not take the answer:\n%s", tail)
	}
}
