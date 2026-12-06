package tls

import (
	"bufio"
	"testing"
)

func TestFragmentationInterop(t *testing.T) {
	frag := func(c *Conn) { c.USetFragmentation(1, 1, 0) }
	t.Run("OpenSSL", func(t *testing.T) {
		s := dockerOpenSSLServer(t, "-tls1_3")
		c, err := dockerDial(s, handshakeSpec(t, VersionTLS13), OpenSSL3(), frag)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := exchange(t, s, c, bufio.NewReader(c), "fragmented"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("BoringSSL", func(t *testing.T) {
		dir, _, _ := bsslCerts(t)
		s := dockerBoringSSLServer(t, dir)
		c, err := dockerDial(s, chromeCaptureSpec(t), BoringSSL(), frag)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		bsslEcho(t, c)
	})
}
