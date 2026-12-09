package wiredin

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/0xConstant1/wiredin/testpeer"
)

func readCapture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/browsers/" + name)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return raw[5:]
}

// echPayload removes and returns the GREASE ECH payload length, which a
// browser draws per connection.
func echPayload(s *ClientHelloSpec) int {
	for _, e := range s.Extensions {
		if x, ok := e.(*GREASEECHExtension); ok {
			n := int(x.PayloadLengths[0])
			x.PayloadLengths = nil
			return n
		}
	}
	return 0
}

func parsed(t *testing.T, msg []byte) *ClientHelloSpec {
	t.Helper()
	s, err := ParseClientHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sortedByID(exts []Extension) []Extension {
	out := slices.Clone(exts)
	slices.SortStableFunc(out, func(a, b Extension) int { return int(a.ExtensionID()) - int(b.ExtensionID()) })
	return out
}

func TestPresetsMatchCaptures(t *testing.T) {
	const phoneHost = "192-168-1-40.sslip.io" // where the phones' hellos went
	for _, c := range []struct {
		p        Profile
		capture  string
		host     string
		shuffled bool
	}{
		{Chrome(), "chrome158.hex", "localhost", true},
		{Chrome(), "chrome-android.hex", phoneHost, true},
		{Edge(), "edge158.hex", "localhost", true},
		{Firefox(), "firefox161.hex", "localhost", false},
		{Safari(), "safari-ios.hex", phoneHost, false},
		{Android(), "../stacks/android-okhttp.hex", phoneHost, false},
	} {
		capMsg := readCapture(t, c.capture)
		gotMsg := captureHello(t, c.p, c.host)
		want, got := parsed(t, capMsg), parsed(t, gotMsg)
		wantECH, gotECH := echPayload(want), echPayload(got)
		var lengths []uint16
		for _, e := range c.p.Spec().Extensions {
			if x, ok := e.(*GREASEECHExtension); ok {
				lengths = x.PayloadLengths
			}
		}
		if (lengths != nil || wantECH != 0) && (!slices.Contains(lengths, uint16(wantECH)) || !slices.Contains(lengths, uint16(gotECH))) {
			t.Errorf("%s: ECH payloads %d (capture) and %d not among %v", c.p.Name, wantECH, gotECH, lengths)
		}
		if len(gotMsg)-gotECH != len(capMsg)-wantECH {
			t.Errorf("%s: hello is %d bytes, capture %d (ECH payloads %d, %d)", c.p.Name, len(gotMsg), len(capMsg), gotECH, wantECH)
		}
		if c.shuffled {
			n := len(want.Extensions)
			if len(got.Extensions) != n {
				t.Fatalf("%s: %d extensions, capture %d", c.p.Name, len(got.Extensions), n)
			}
			for _, i := range []int{0, n - 1} {
				if _, ok := got.Extensions[i].(*GREASEExtension); !ok {
					t.Errorf("%s: extension %d is %T, want GREASE", c.p.Name, i, got.Extensions[i])
				}
			}
			want.Extensions = sortedByID(want.Extensions)
			got.Extensions = sortedByID(got.Extensions)
		}
		if !reflect.DeepEqual(got, want) {
			gj, _ := MarshalSpecJSON(got)
			wj, _ := MarshalSpecJSON(want)
			t.Errorf("%s (%s): hello\n%s\nwant\n%s", c.p.Name, c.capture, gj, wj)
		}
	}
}

func TestPresetsShuffle(t *testing.T) {
	orders := map[string]bool{}
	for range 20 {
		var ids []string
		for _, e := range parsed(t, captureHello(t, Chrome(), "localhost")).Extensions {
			ids = append(ids, hex.EncodeToString([]byte{byte(e.ExtensionID() >> 8), byte(e.ExtensionID())}))
		}
		orders[strings.Join(ids, ",")] = true
	}
	if len(orders) < 2 {
		t.Errorf("20 Chrome hellos share one extension order")
	}
}

func TestPresetsHandshake(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.NextProtos = []string{"h2", "http/1.1"} })
	for _, prof := range []Profile{Chrome(), Edge(), Firefox(), Safari(), Android()} {
		c, err := dialPeer(t, p, nil, prof)
		if err != nil {
			t.Errorf("%s: %v", prof.Name, err)
			continue
		}
		st := c.ConnectionState()
		if st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != "h2" {
			t.Errorf("%s: version %x, ALPN %q", prof.Name, st.Version, st.NegotiatedProtocol)
		}
		echo(t, c)
		c.Close()
	}
}

func TestSafariSpec(t *testing.T) {
	var ids []uint16
	for _, e := range parsed(t, captureHello(t, Safari(), "localhost")).Extensions {
		ids = append(ids, e.ExtensionID())
	}
	want := []uint16{GREASE, 0, 23, 65281, 10, 11, 16, 5, 13, 18, 51, 45, 43, 27, GREASE}
	if !slices.Equal(ids, want) {
		t.Errorf("Safari extensions %v, want %v", ids, want)
	}
}

func TestPresetNames(t *testing.T) {
	for want, p := range map[string]Profile{"chrome": Chrome(), "edge": Edge(), "firefox": Firefox(), "safari": Safari(), "android": Android()} {
		if p.Name != want {
			t.Errorf("preset named %q, want %q", p.Name, want)
		}
	}
	for _, p := range []Profile{Chrome(), Edge(), ChromeQUIC(), Safari()} {
		if !reflect.DeepEqual(p.Stack, BoringSSL()) {
			t.Errorf("%s stack differs from BoringSSL()", p.Name)
		}
	}
	if !reflect.DeepEqual(Firefox().Stack, NSS()) {
		t.Error("firefox stack differs from NSS()")
	}
	want := BoringSSL()
	want.FalseStart, want.RejectBrainpoolChain = false, false
	if !reflect.DeepEqual(Android().Stack, want) {
		t.Error("android stack is not BoringSSL() without Chrome's False Start and chain rule")
	}
}

// TestChromeCookiePermuted: BoringSSL permutes the HelloRetryRequest cookie
// with the other extensions, as lab port 8462 shows.
func TestChromeCookiePermuted(t *testing.T) {
	at := map[int]bool{}
	for range 20 {
		exts := ShuffleChromeExtensions(Chrome().Spec().Extensions)
		i := slices.IndexFunc(exts, func(e Extension) bool { _, ok := e.(*CookieExtension); return ok })
		if i <= 0 || i >= len(exts)-2 {
			t.Fatalf("cookie at %d of %d extensions", i, len(exts))
		}
		at[i] = true
	}
	if len(at) < 2 {
		t.Error("20 Chrome hellos place the cookie alike")
	}
}

func TestShuffleAppliedPerConnection(t *testing.T) {
	idsOf := func(exts []Extension) string {
		var ids []uint16
		for _, e := range exts {
			ids = append(ids, e.ExtensionID())
		}
		return fmt.Sprint(ids)
	}
	first := idsOf(Chrome().Spec().Extensions)
	for range 20 {
		if got := idsOf(Chrome().Spec().Extensions); got != first {
			t.Fatal("Chrome().Spec() changes its extension order between calls")
		}
	}
	if !Chrome().Spec().ShuffleExtensions || !ChromeQUIC().Spec().ShuffleExtensions || !Edge().Spec().ShuffleExtensions {
		t.Error("Chromium presets do not declare the shuffle")
	}
	orders := map[string]bool{}
	for range 20 {
		exts := parsed(t, captureHello(t, Chrome(), "localhost")).Extensions
		if _, ok := exts[0].(*GREASEExtension); !ok {
			t.Fatalf("first extension %T", exts[0])
		}
		orders[idsOf(exts)] = true
	}
	if len(orders) < 2 {
		t.Error("20 Chrome connections share one extension order")
	}
}
