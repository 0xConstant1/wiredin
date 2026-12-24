package httpc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/dial"
	"github.com/0xConstant1/wiredin/httpc/internal/h1"
	"github.com/0xConstant1/wiredin/httpc/internal/h2"
)

// pool is one route's connections. Client.mu guards it, and is never held across a dial,
// I/O, or a connection method other than h2's Reserve and Retire.
type pool struct {
	h2      []*conn2
	idle    []*conn1  // parked, oldest first
	dialing *dialCall // a burst shares one dial, and so one h2 connection
	refused bool      // the origin picked http/1.1 over h2, or its h2 connection was no use
	// offer is what the hello offers once refused; see H2Stack.Refused and NoSettings.
	offer wiredin.RefusalMode
}

// conn1 is an HTTP/1 connection. Its single holder is the pool's idle list or one request.
type conn1 struct {
	c   *h1.Conn
	tls *tls.ConnectionState
	seq uint64
	// timer closes it at the profile's IdleTimeout while parked; nil unless IdleCheck is
	// IdleOnTimer. A park bumps gen, so a callback from an earlier park that is already
	// running does nothing.
	timer    *time.Timer
	gen      uint64
	parkedAt time.Time
}

// unpark stops the timer of a connection taken from the idle list.
func (cn *conn1) unpark() {
	if cn.timer != nil {
		cn.timer.Stop()
	}
	cn.gen++
}

// conn2 is an HTTP/2 connection, shared by every request that reserves a stream on it.
type conn2 struct {
	c       *h2.Conn
	key     poolKey
	tls     *tls.ConnectionState
	seq     uint64
	streams int // streams ever reserved
	active  int // streams whose response has not ended
	// idleSince is when active last fell to 0.
	idleSince time.Time
	// refused is how many streams the server refused; at RetryPolicy.RefusedLimit it is
	// retired.
	refused int
	// retired takes no more streams and closes when the last one ends.
	retired bool
}

// dialCall is a dial that requests able to share an h2 connection wait on. done closes
// once it ended; err and abandoned are set before.
type dialCall struct {
	done chan struct{}
	err  *RequestError
	// abandoned reports that the dialing request's ctx ended, so the failure is not the
	// waiters' and they dial for themselves.
	abandoned bool
}

// lease is a connection one attempt holds: an h1 connection, or a reserved h2 stream.
type lease struct {
	h1     *conn1
	h2     *conn2
	reused bool
}

// acquire returns a connection for one attempt, numbered above after: a stream on a
// pooled h2 connection, a parked h1 connection that is still alive, or a new one. A
// request that could share an h2 connection waits on a dial already running for its route.
//
// Under a ConnPolicy.IdleCheck other than IdleOnTimer it first closes the connections idle
// for too long.
func (c *Client) acquire(ctx context.Context, rt route, after uint64) (lease, *RequestError) {
	check := c.profile.HTTP.Conn.IdleCheck
	if check == wiredin.IdleOnRequest {
		c.sweep(func(poolKey) bool { return true })
	}
	swept := check != wiredin.IdleOnSocketRequest
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return lease{}, &RequestError{Err: ErrClosed}
		}
		p := c.pool(rt.key)
		cn, drained := p.reserveH2(after, c.profile.HTTP.H2 != nil &&
			c.profile.HTTP.H2.GoAway.Drain == wiredin.DrainUntilNextRequest)
		if cn != nil {
			l := lease{h2: cn, reused: cn.streams > 0}
			cn.streams++
			cn.active++
			c.mu.Unlock()
			closeAll(nil, drained)
			return l, nil
		}
		if len(drained) > 0 {
			c.tidy(rt.key, p)
			c.mu.Unlock()
			closeAll(nil, drained)
			continue
		}
		if !swept {
			swept = true
			c.tidy(rt.key, p)
			c.mu.Unlock()
			c.sweep(func(k poolKey) bool { return k.proxy == rt.key.proxy })
			continue
		}
		if cn := p.takeNewest(after); cn != nil {
			c.tidy(rt.key, p)
			c.mu.Unlock()
			if cn.c.Alive() {
				return lease{h1: cn, reused: true}, nil
			}
			cn.c.Close()
			continue
		}
		if dc := p.dialing; dc != nil {
			c.mu.Unlock()
			select {
			case <-dc.done:
			case <-ctx.Done():
				return lease{}, &RequestError{Phase: PhaseDial, Err: ctx.Err()}
			}
			if dc.err != nil && !dc.abandoned {
				e := *dc.err
				return lease{}, &e
			}
			continue
		}
		var dc *dialCall
		if rt.scheme == "https" && c.offersH2 && !p.refused {
			dc = &dialCall{done: make(chan struct{})}
			p.dialing = dc
		}
		offer := p.offer
		c.mu.Unlock()
		return c.dialNew(ctx, rt, offer, dc)
	}
}

// dialNew opens a connection for one attempt and, when it speaks h2, pools it. dc, when
// set, is the dial other requests wait on.
func (c *Client) dialNew(
	ctx context.Context, rt route, offer wiredin.RefusalMode, dc *dialCall,
) (lease, *RequestError) {
	nc, st, rerr := c.connect(ctx, rt, offer)

	c.mu.Lock()
	if dc != nil {
		defer close(dc.done)
		dc.err, dc.abandoned = rerr, ctx.Err() != nil
		if p := c.pools[rt.key]; p != nil {
			p.dialing = nil
			c.tidy(rt.key, p)
		}
	}
	if rerr != nil {
		c.mu.Unlock()
		return lease{}, rerr
	}
	if c.closed {
		c.mu.Unlock()
		nc.Close()
		return lease{}, &RequestError{Err: ErrClosed}
	}
	c.seq++
	p := c.pool(rt.key)
	if st != nil && st.NegotiatedProtocol == "h2" {
		if c.profile.HTTP.H2 == nil {
			c.tidy(rt.key, p)
			c.mu.Unlock()
			nc.Close()
			return lease{}, &RequestError{Phase: PhaseTLS, Err: errors.New(
				"server chose h2, which the profile cannot speak")}
		}
		cn := &conn2{key: rt.key, tls: st, seq: c.seq}
		if tc, ok := nc.(*tlsConn); ok && c.profile.HTTP.H2.Idle != nil {
			tc.setKeepAlive(c.profile.HTTP.H2.Idle.TCPKeepAlive)
		}
		idle, _ := c.h2Idle()
		if c.profile.HTTP.Conn.IdleCheck != wiredin.IdleOnTimer {
			idle = 0
		}
		cn.c = h2.New(nc, *c.profile.HTTP.H2, idle, func(*h2.Conn, error) { c.gone(cn) })
		if !cn.c.Reserve() {
			c.mu.Unlock()
			cn.c.Close()
			return lease{}, &RequestError{Phase: PhaseWrite, Proto: ProtoH2, Err: fmt.Errorf(
				"%w: the new connection took no stream", ErrConnClosed)}
		}
		cn.streams, cn.active = 1, 1
		p.h2 = append(p.h2, cn)
		c.mu.Unlock()
		return lease{h2: cn}, nil
	}
	if st != nil && c.offersH2 && offer == wiredin.RefusalKeepOffering {
		p.refused, p.offer = true, c.profile.HTTP.H2.Refused
	}
	c.tidy(rt.key, p)
	c.mu.Unlock()
	return lease{h1: &conn1{c: h1.New(nc, c.profile.HTTP.H1), tls: st, seq: c.seq}}, nil
}

// noSettings has the hellos to k's origin offer what H2Stack.NoSettings says from now on.
func (c *Client) noSettings(k poolKey) {
	mode := c.profile.HTTP.H2.NoSettings
	if mode == wiredin.RefusalKeepOffering {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		p := c.pool(k)
		p.refused, p.offer = true, mode
	}
}

// connect dials the route and, for https, runs the profile's TLS over it. The hello offers
// what offer says.
func (c *Client) connect(
	ctx context.Context, rt route, offer wiredin.RefusalMode,
) (net.Conn, *tls.ConnectionState, *RequestError) {
	raw, err := c.dial.Dial(ctx, rt.addr, rt.proxy, rt.addrs)
	if err != nil {
		phase := PhaseDial
		if _, ok := errors.AsType[*dial.HandshakeError](err); ok {
			phase = PhaseProxy
		}
		return nil, nil, &RequestError{Phase: phase, Err: err}
	}
	if rt.scheme == "http" {
		return raw, nil, nil
	}

	cfg := &tls.Config{}
	if c.tls != nil {
		cfg = c.tls.Clone()
	}
	cfg.ServerName = rt.host
	cfg.ClientSessionCache = c.sessions
	opts := c.tlsOpts
	if c.offersH2 {
		switch offer {
		case wiredin.RefusalNoALPN:
			opts = append(slices.Clip(opts), wiredin.WithALPN())
		case wiredin.RefusalH1Only:
			opts = append(slices.Clip(opts), wiredin.WithALPN("http/1.1"))
		}
	}
	ck := &corkConn{Conn: raw}
	uc, err := wiredin.UClient(ck, cfg, c.profile, opts...)
	if err != nil {
		raw.Close()
		return nil, nil, &RequestError{Phase: PhaseTLS, Err: err}
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, nil, &RequestError{Phase: PhaseTLS, Err: err}
	}
	st := uc.ConnectionState()
	return &tlsConn{UConn: uc, raw: ck}, &st, nil
}

// park keeps an h1 connection whose response ended for the next request, until the
// profile's IdleTimeout passes and, unless IdleCheck is IdleOnTimer, a request sweeps it;
// under 0, or once the client closed, it closes it.
func (c *Client) park(k poolKey, cn *conn1) {
	idle := c.profile.HTTP.Conn.IdleTimeout
	c.mu.Lock()
	if c.closed || idle == 0 {
		c.mu.Unlock()
		cn.c.Close()
		return
	}
	p := c.pool(k)
	cn.gen++
	cn.parkedAt = time.Now()
	if c.profile.HTTP.Conn.IdleCheck == wiredin.IdleOnTimer {
		gen := cn.gen
		cn.timer = time.AfterFunc(idle, func() { c.expire(k, cn, gen) })
	}
	p.idle = append(p.idle, cn)
	c.mu.Unlock()
}

// expire closes a parked h1 connection whose idle timeout passed, unless it left the
// idle list since.
func (c *Client) expire(k poolKey, cn *conn1, gen uint64) {
	c.mu.Lock()
	p := c.pools[k]
	i := -1
	if p != nil && cn.gen == gen {
		i = slices.Index(p.idle, cn)
	}
	if i >= 0 {
		p.idle = slices.Delete(p.idle, i, i+1)
		c.tidy(k, p)
	}
	c.mu.Unlock()
	if i >= 0 {
		cn.c.Close()
	}
}

// sweep closes the connections idle past their timeout in the pools in reports true for.
func (c *Client) sweep(in func(poolKey) bool) {
	var (
		h1s []*conn1
		h2s []*conn2
	)
	now := time.Now()
	h1Limit := c.profile.HTTP.Conn.IdleTimeout
	c.mu.Lock()
	for k, p := range c.pools {
		if !in(k) {
			continue
		}
		p.idle = slices.DeleteFunc(p.idle, func(cn *conn1) bool {
			if now.Sub(cn.parkedAt) < h1Limit {
				return false
			}
			cn.unpark()
			h1s = append(h1s, cn)
			return true
		})
		p.h2 = slices.DeleteFunc(p.h2, func(cn *conn2) bool {
			limit, limited := c.h2Idle()
			if !limited || cn.active > 0 || now.Sub(cn.idleSince) < limit {
				return false
			}
			h2s = append(h2s, cn)
			return true
		})
		c.tidy(k, p)
	}
	c.mu.Unlock()
	closeAll(h1s, h2s)
}

// h2Idle returns how long an h2 connection without streams may stay open, H2Stack.Idle's or
// else ConnPolicy's, and whether that is limited at all.
func (c *Client) h2Idle() (limit time.Duration, limited bool) {
	if idle := c.profile.HTTP.H2.Idle; idle != nil {
		return idle.Timeout, !idle.NoTimeout
	}
	return c.profile.HTTP.Conn.IdleTimeout, true
}

// streamDone ends a stream's hold on its h2 connection. The last stream to end closes a
// retired connection, and any connection under an idle timeout of 0.
func (c *Client) streamDone(cn *conn2) {
	limit, limited := c.h2Idle()
	c.mu.Lock()
	cn.active--
	last := false
	if cn.active == 0 {
		cn.idleSince = time.Now()
		last = (cn.retired || limited && limit == 0) && c.removeH2(cn)
	}
	c.mu.Unlock()
	if last {
		cn.c.Close()
	}
}

// refusedStream counts a stream the server refused on cn and, at RetryPolicy.RefusedLimit,
// gives cn no more and closes it once it carries none; an abort then sends neither GOAWAY nor
// close_notify. It reports whether cn is retired.
func (c *Client) refusedStream(cn *conn2, abort bool) bool {
	limit := c.profile.HTTP.Conn.Retry.RefusedLimit
	c.mu.Lock()
	cn.refused++
	if limit == 0 || cn.refused < limit {
		c.mu.Unlock()
		return false
	}
	cn.c.Retire()
	cn.retired = true
	last := cn.active == 0 && c.removeH2(cn)
	c.mu.Unlock()
	switch {
	case last && abort:
		cn.c.Abort()
	case last:
		cn.c.Close()
	}
	return true
}

// gone drops an h2 connection that ended on its own. The connection calls it from its own
// goroutine, holding no lock.
func (c *Client) gone(cn *conn2) {
	c.mu.Lock()
	c.removeH2(cn)
	c.mu.Unlock()
}

// removeH2 drops cn from its pool and reports whether it was there.
func (c *Client) removeH2(cn *conn2) bool {
	p := c.pools[cn.key]
	if p == nil {
		return false
	}
	i := slices.Index(p.h2, cn)
	if i < 0 {
		return false
	}
	p.h2 = slices.Delete(p.h2, i, i+1)
	c.tidy(cn.key, p)
	return true
}

// pool returns k's pool, making it when there is none. The client must not be closed.
func (c *Client) pool(k poolKey) *pool {
	p := c.pools[k]
	if p == nil {
		p = &pool{}
		c.pools[k] = p
	}
	return p
}

// tidy drops a pool that holds nothing worth keeping.
func (c *Client) tidy(k poolKey, p *pool) {
	if len(p.h2) == 0 && len(p.idle) == 0 && p.dialing == nil && !p.refused {
		delete(c.pools, k)
	}
}

// reserveH2 reserves a stream on the first h2 connection numbered above after that takes
// one. With closeDrained it also takes out, for the caller to close, the connections it
// passed that take no stream while none is open: the server's GOAWAY drained them.
func (p *pool) reserveH2(after uint64, closeDrained bool) (*conn2, []*conn2) {
	var drained []*conn2
	for i := 0; i < len(p.h2); i++ {
		cn := p.h2[i]
		switch {
		case cn.seq <= after:
		case cn.c.Reserve():
			return cn, drained
		case closeDrained && cn.active == 0:
			drained = append(drained, cn)
			p.h2 = slices.Delete(p.h2, i, i+1)
			i--
		}
	}
	return nil, drained
}

// takeNewest takes the most recently parked connection numbered above after.
func (p *pool) takeNewest(after uint64) *conn1 {
	for i := len(p.idle) - 1; i >= 0; i-- {
		cn := p.idle[i]
		if cn.seq > after {
			p.idle = slices.Delete(p.idle, i, i+1)
			cn.unpark()
			return cn
		}
	}
	return nil
}

// takeIdle takes every parked connection.
func (p *pool) takeIdle() []*conn1 {
	idle := p.idle
	for _, cn := range idle {
		cn.unpark()
	}
	p.idle = nil
	return idle
}
