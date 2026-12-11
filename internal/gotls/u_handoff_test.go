package tls

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"
)

// uTakeOver writes data and closes as a record layer that follows h.
func uTakeOver(t *testing.T, h *Handoff, data []byte) {
	t.Helper()
	out := &halfConn{version: VersionTLS13, uPad: h.WritePadding}
	out.setTrafficSecret(cipherSuiteTLS13ByID(h.CipherSuite), QUICEncryptionLevelApplication, h.WriteSecret)
	binary.BigEndian.PutUint64(out.seq[:], h.WriteSeq)
	write := func(typ recordType, content []byte) {
		rec, err := out.encrypt([]byte{byte(typ), 3, 3, 0, 0}, content, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.Conn.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	for len(data) > 0 {
		n := min(len(data), h.MaxWritePayload)
		write(recordTypeApplicationData, data[:n])
		data = data[n:]
	}
	for _, a := range h.CloseAlerts {
		write(recordTypeAlert, []byte{alertLevelWarning, a})
	}
	h.Conn.Close()
}

// TestHandoffWritesAndCloses: a record layer that takes over a TLS 1.3
// connection and follows the Handoff writes the records and the close the
// stack's Conn writes.
func TestHandoffWritesAndCloses(t *testing.T) {
	pki := newTestPKI(t)
	cert := pki.leaf(t, "peer.test", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	const large = 40000
	for _, tc := range []struct {
		name  string
		stack Stack
		full  bool // Config.DynamicRecordSizingDisabled
	}{{"Go", Stack{}, true}, {"OpenSSL3", OpenSSL3(), false}, {"SunJSSE25", SunJSSE25(), false}} {
		var got [2][]string
		for i, handoff := range []bool{false, true} {
			r := newRun(t, tc.stack, VersionTLS13, cert, &Config{ServerName: "peer.test", RootCAs: pki.roots,
				DynamicRecordSizingDisabled: tc.full})
			if err := r.c.Handshake(); err != nil {
				t.Fatal(err)
			}
			if err := <-r.server; err != nil {
				t.Fatal(err)
			}
			if !handoff {
				if _, err := r.c.Write(make([]byte, large)); err != nil {
					t.Fatal(err)
				}
				r.c.Close()
			} else {
				h, err := r.c.UHandoff()
				if err != nil {
					t.Fatal(err)
				}
				if !h.FullRecords {
					t.Fatalf("%s: the handoff does not fill records", tc.name)
				}
				uTakeOver(t, h, make([]byte, large))
			}
			recs := r.records()
			got[i] = uSummary(recs)
			for j, rec := range recs {
				got[i][j] += fmt.Sprintf(" %d+%d", len(rec.content), rec.padding)
			}
		}
		if !slices.Equal(got[1], got[0]) {
			t.Errorf("%s: after a handoff the client wrote %q, want %q", tc.name, got[1], got[0])
		}
	}
}
