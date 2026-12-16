package httpc

import (
	"context"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin"
)

// logConn records the length of each TLS record in each socket write that carries only
// application data records, and the TCP keep-alive the client sets.
type logConn struct {
	net.Conn

	mu        sync.Mutex
	writes    [][]int
	keepAlive []net.KeepAliveConfig
}

func (c *logConn) Write(b []byte) (int, error) {
	var recs []int
	for rest := b; len(rest) >= 5; {
		n := int(rest[3])<<8 | int(rest[4])
		if rest[0] != 23 {
			recs = nil
			break
		}
		recs = append(recs, n)
		rest = rest[min(len(rest), 5+n):]
	}
	if len(recs) > 0 {
		c.mu.Lock()
		c.writes = append(c.writes, recs)
		c.mu.Unlock()
	}
	return c.Conn.Write(b)
}

func (c *logConn) SetKeepAliveConfig(cfg net.KeepAliveConfig) error {
	c.mu.Lock()
	c.keepAlive = append(c.keepAlive, cfg)
	c.mu.Unlock()
	return nil
}

func (c *logConn) log() ([][]int, []net.KeepAliveConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes, c.keepAlive
}

// logDialer dials TCP and keeps the last connection's log.
type logDialer struct {
	mu   sync.Mutex
	last *logConn
}

func (d *logDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	nc, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	lc := &logConn{Conn: nc}
	d.mu.Lock()
	d.last = lc
	d.mu.Unlock()
	return lc, nil
}

func (d *logDialer) conn() *logConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.last
}

// maxRecords returns the most records any one socket write carried.
func maxRecords(writes [][]int) int {
	n := 0
	for _, w := range writes {
		n = max(n, len(w))
	}
	return n
}

func TestRecordsShareAWrite(t *testing.T) {
	tests := []struct {
		name   string
		preset string
		mode   string
		edit   func(*wiredin.HTTPStack)
		post   bool
		want   int
	}{
		{
			name:   "BodyRecordApart writes the head and the body as two records",
			preset: "dotnet-10",
			mode:   "h1",
			edit:   func(s *wiredin.HTTPStack) { s.H1.BodyWrite = wiredin.BodyRecordApart },
			post:   true,
			want:   2,
		},
		{
			name:   "BodyWithHead writes them as one",
			preset: "dotnet-10",
			mode:   "h1",
			post:   true,
			want:   1,
		},
		{
			name:   "ControlRecords writes the preface, SETTINGS, WINDOW_UPDATE and HEADERS as four",
			preset: "okhttp-jvm-25",
			mode:   "h2",
			want:   4,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			leakCheck(t)
			srv := startServer(t, tt.mode, nil, echo)
			d := &logDialer{}
			p := preset(t, tt.preset, tt.edit)
			c := newClient(t, p, srv.trust(), WithDialer(d))
			req := get(t, srv.URL)
			if tt.post {
				var err error
				if req, err = NewRequest(http.MethodPost, srv.URL, nil, make([]byte, 1024)); err != nil {
					t.Fatal(err)
				}
			}
			do(t, c, req)
			writes, _ := d.conn().log()
			if got := maxRecords(writes); got != tt.want {
				t.Errorf("records per write = %v, want at most %d in one", writes, tt.want)
			}
		})
	}
}

func TestH2IdleKeepAlive(t *testing.T) {
	leakCheck(t)
	srv := startServer(t, "h2", nil, echo)
	d := &logDialer{}
	p := preset(t, "okhttp-jvm-25", func(s *wiredin.HTTPStack) {
		s.H2.Idle = &wiredin.H2Idle{Timeout: time.Minute, TCPKeepAlive: 10 * time.Minute}
	})
	c := newClient(t, p, srv.trust(), WithDialer(d))
	do(t, c, get(t, srv.URL))
	_, got := d.conn().log()
	want := net.KeepAliveConfig{Enable: true, Idle: 10 * time.Minute, Interval: 10 * time.Minute}
	if len(got) != 1 || got[0] != want {
		t.Errorf("keep-alive set to %+v, want [%+v]", got, want)
	}
}
