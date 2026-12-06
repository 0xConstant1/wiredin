package tls

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"testing"
)

func TestRecordSizeLimitGnuTLS(t *testing.T) {
	for _, v := range []uint16{VersionTLS13, VersionTLS12} {
		prio := "NORMAL:-VERS-ALL:+VERS-TLS1.3"
		offer := uint16(0x4001)
		if v == VersionTLS12 {
			prio, offer = "NORMAL:-VERS-ALL:+VERS-TLS1.2", 0x4000
		}
		for _, tc := range []struct {
			name         string
			server, ours uint16
		}{{"server limit 512", 512, offer}, {"client limit 256", 0, 256}} {
			args := []string{"--priority=" + prio}
			if tc.server != 0 {
				args = append(args, "--recordsize="+strconv.Itoa(int(tc.server)))
			}
			s := dockerGnuTLSServer(t, args...)
			c, r := dialDocker(t, s, recordLimitSpec(t, v, tc.ours), Stack{}, nil)
			// gnutls-serv echoes whole lines.
			want := bytes.Repeat([]byte(strings.Repeat("0123456789", 10)[:99]+"\n"), 50)
			go c.Write(want)
			got := make([]byte, len(want))
			if _, err := io.ReadFull(r, got); err != nil {
				t.Fatalf("%x %s: %v", v, tc.name, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%x %s: echo differs", v, tc.name)
			}
		}
	}
}
