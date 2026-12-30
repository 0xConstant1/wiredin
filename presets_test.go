package wiredin

import (
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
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

// echPayload removes and returns the GREASE ECH payload length, and removes
// the cipher suite, which a browser draws per connection.
func echPayload(s *ClientHelloSpec) int {
	for _, e := range s.Extensions {
		if x, ok := e.(*GREASEECHExtension); ok {
			n := int(x.PayloadLengths[0])
			x.PayloadLengths, x.CipherSuites = nil, nil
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
	b, err := os.ReadFile("testdata/browsers/captures.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct{ File, Preset, Host string }
	if err := json.Unmarshal(b, &entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		p, err := Preset(e.Preset)
		if err != nil {
			t.Fatal(err)
		}
		c := struct {
			p        Profile
			capture  string
			host     string
			shuffled bool
		}{p, e.File, e.Host, p.Spec().ShuffleExtensions}
		capMsg := readCapture(t, c.capture)
		gotMsg := captureHello(t, c.p, c.host)
		want, got := parsed(t, capMsg), parsed(t, gotMsg)
		var lengths []uint16
		var suites []HPKESymmetricCipherSuite
		for _, e := range c.p.Spec().Extensions {
			if x, ok := e.(*GREASEECHExtension); ok {
				lengths, suites = x.PayloadLengths, x.CipherSuites
			}
		}
		for _, s := range []*ClientHelloSpec{want, got} {
			for _, e := range s.Extensions {
				if x, ok := e.(*GREASEECHExtension); ok && !slices.Contains(suites, x.CipherSuites[0]) {
					t.Errorf("%s (%s): ECH suite %v not among %v", c.p.Name, c.capture, x.CipherSuites[0], suites)
				}
			}
		}
		wantECH, gotECH := echPayload(want), echPayload(got)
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
	want.FalseStart, want.RejectBrainpoolChain, want.NoCloseNotify = false, false, false
	want.Nagle, want.FullRecords = true, true
	if !reflect.DeepEqual(Android().Stack, want) {
		t.Error("android stack is not BoringSSL() without Chrome's False Start and chain rule, with close_notify, Nagle's algorithm and full records")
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

// TestFirefoxECHSuites: Firefox 161's GREASE ECH draws AES-128-GCM or
// ChaCha20-Poly1305 per connection (11 and 7 of 18 lab hellos).
func TestFirefoxECHSuites(t *testing.T) {
	seen := map[uint16]bool{}
	for range 40 {
		for _, e := range parsed(t, captureHello(t, Firefox(), "localhost")).Extensions {
			if x, ok := e.(*GREASEECHExtension); ok {
				seen[x.CipherSuites[0].AEAD] = true
			}
		}
	}
	if !seen[1] || !seen[3] || len(seen) != 2 {
		t.Errorf("Firefox GREASE ECH AEADs %v, want 1 and 3", seen)
	}
}

// TestStackPresets checks that each stack preset finishes a TLS 1.3
// handshake on the protocol its client offers, and resumes only where the
// client does: .NET 10, OkHttp, curl and OpenSSL with a session cache offer the
// last session, .NET 6, urllib and SABnzbd never do.
func TestStackPresets(t *testing.T) {
	p := testpeer.Start(t, func(c *tls.Config) { c.NextProtos = []string{"h2", "http/1.1"} })
	for _, c := range []struct {
		name, alpn string
		resumes    bool
	}{
		{"dotnet-10", "h2", true},
		{"dotnet-6", "h2", false},
		{"okhttp-jvm-25", "h2", true},
		{"python-urllib-3.14", "http/1.1", false},
		{"openssl-3.5", "", true},
		{"curl-8.23", "h2", true},
		{"sabnzbd-5.2", "http/1.1", false},
		{"sabnzbd-search-5.2", "http/1.1", false},
		{"sabnzbd-news-5.2", "", false},
	} {
		prof, err := Preset(c.name)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := dialPeer(t, p, nil, prof)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if st := conn.ConnectionState(); st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != c.alpn {
			t.Errorf("%s: version %x, ALPN %q", c.name, st.Version, st.NegotiatedProtocol)
		}
		echo(t, conn)
		conn.Close()
		if got := resumes(t, p, tls.NewLRUClientSessionCache(4), prof); got != c.resumes {
			t.Errorf("%s: resumed %v", c.name, got)
		}
	}
}

// TestStackPresetsResumedOrder checks that the presets of clients that resume
// put pre_shared_key where their resumed captures do: last.
func TestStackPresetsResumedOrder(t *testing.T) {
	for name, capture := range map[string]string{"dotnet-10": "dotnet10.hex", "okhttp-jvm-25": "okhttp4.11-jdk25.hex", "curl-8.23": "curl8.23.hex", "prowlarr-3.1": "prowlarr3.1.hex", "nzbhydra2-9.4": "nzbhydra2-9.4.hex"} {
		prof, err := Preset(name)
		if err != nil {
			t.Fatal(err)
		}
		var got, want []uint16
		for _, e := range parsed(t, readCapture(t, "../stacks/resumed/"+capture)).Extensions {
			want = append(want, e.ExtensionID())
		}
		for _, e := range prof.Spec().Extensions {
			// .NET's resumed capture lacks ALPN, which .NET drops for an
			// origin that answered without h2; compare the rest.
			if _, alpn := e.(*ALPNExtension); !alpn || slices.Contains(want, 16) {
				got = append(got, e.ExtensionID())
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: extensions %v, resumed capture %v", name, got, want)
		}
	}
}
