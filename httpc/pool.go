package httpc

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/dial"
	"github.com/0xConstant1/wiredin/httpc/internal/h1"
	"github.com/0xConstant1/wiredin/httpc/internal/h2"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// _unseenIdle is how long HangupUnseen trusts a parked connection for any method; OkHttp's
// IDLE_CONNECTION_HEALTHY_NS.
const _unseenIdle = 10 * time.Second

// pool is one route's connections. Client.mu guards it, and is never held across a dial,
// I/O, or a connection method other than h2's Reserve and Retire.
type pool struct {
	h2      []*conn2
	idle    []*conn1  // parked, oldest first
	dialing *dialCall // a burst shares one dial, and so one h2 connection
	refused bool      // the origin picked http/1.1 over h2, or h2 failed with it
	// offer is what the hello offers once refused; see H2Stack.Refused, NoSettings and
	// H1Required.
	offer wiredin.RefusalMode
	// fence is the last connection its later requests leave alone, and fenced has the next
	// new one become it; see H2Stack.NoSettings.
	fence  uint64
	fenced bool
	usedAt time.Time // when a request last asked for a connection
	// tunnels is set once the origin allowed WebSockets over h2, for WebSocketH2.Remembers.
	tunnels bool
}

// conn1 is an HTTP/1 connection. Its single holder is the pool's idle list or one request.
type conn1 struct {
	c   *h1.Conn
	nc  net.Conn // c's, for its TCP keep-alive
	tls *tls.ConnectionState
	seq uint64
	// timer closes it at the profile's IdleTimeout while parked; nil unless IdleCheck is
	// IdleOnTimer. A park bumps gen, so a callback from an earlier park that is already
	// running does nothing.
	timer    *time.Timer
	gen      uint64
	parkedAt time.Time
	openedAt time.Time
	dead     bool // the server closed it while parked, and ConnPolicy.Hangup resets it later
	// slow gives it LongKeepAlive's probes, and slowed is set once it did.
	slow   *time.Timer
	slowed atomic.Bool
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
	openedAt  time.Time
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
// With only1 it takes HTTP/1.1 connections alone, and a new one offers nothing else.
//
// Under a ConnPolicy.IdleCheck other than IdleOnTimer it first closes the connections idle
// for too long.
func (c *Client) acquire(
	ctx context.Context, rt route, method string, after uint64, only1 bool,
) (lease, *RequestError) {
	check := c.profile.HTTP.Conn.IdleCheck
	if check == wiredin.IdleOnRequest && c.sweepDue() {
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
		c.forget(p)
		var (
			cn      *conn2
			drained []*conn2
		)
		if !only1 {
			cn, drained = p.reserveH2(after, c.profile.HTTP.H2 != nil &&
				c.profile.HTTP.H2.GoAway.Drain == wiredin.DrainUntilNextRequest)
		}
		if cn != nil {
			l := lease{h2: cn, reused: cn.streams > 0}
			cn.streams++
			cn.active++
			c.mu.Unlock()
			c.closeAll(nil, drained)
			return l, nil
		}
		if len(drained) > 0 {
			c.tidy(rt.key, p)
			c.mu.Unlock()
			c.closeAll(nil, drained)
			continue
		}
		if !swept {
			swept = true
			c.tidy(rt.key, p)
			c.mu.Unlock()
			c.sweep(func(k poolKey) bool { return k.proxy == rt.key.proxy })
			continue
		}
		if cn := p.takeNewest(max(after, p.fence)); cn != nil {
			c.tidy(rt.key, p)
			c.mu.Unlock()
			if c.unseen(cn, method) || cn.c.Alive() {
				return lease{h1: cn, reused: true}, nil
			}
			if c.profile.HTTP.Conn.Hangup == wiredin.HangupReset {
				wire.ResetOnClose(cn.nc)
			}
			cn.c.Close()
			continue
		}
		if dc := p.dialing; dc != nil && !only1 {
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
		if rt.scheme == "https" && c.offersH2 && !p.refused && !only1 {
			dc = &dialCall{done: make(chan struct{})}
			p.dialing = dc
		}
		offer := p.offer
		if only1 {
			offer = wiredin.RefusalH1Only
		}
		c.mu.Unlock()
		return c.dialNew(ctx, rt, offer, dc)
	}
}

// dialNew opens a connection for one attempt and, when it speaks h2, pools it. dc, when
// set, is the dial other requests wait on.
func (c *Client) dialNew(
	ctx context.Context, rt route, offer wiredin.RefusalMode, dc *dialCall,
) (lease, *RequestError) {
	nc, st, rerr := c.connect(ctx, rt, c.profile, offer)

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
		cn := &conn2{key: rt.key, tls: st, seq: c.seq, openedAt: time.Now()}
		if c.profile.HTTP.H2.Idle != nil {
			setKeepAlive(nc, dial.KeepAlive(
				wiredin.ConnPolicy{}, c.profile.HTTP.H2.Idle.TCPKeepAlive))
		}
		idle, _ := c.h2Idle()
		if c.profile.HTTP.Conn.IdleCheck != wiredin.IdleOnTimer {
			idle = 0
		}
		cn.c = h2.New(nc, *c.profile.HTTP.H2, idle, func(*h2.Conn, error) { c.gone(cn) })
		if c.profile.HTTP.Conn.CloseResets {
			cn.c.ResetOnClose()
		}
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
		p.refused, p.offer, p.usedAt = true, c.profile.HTTP.H2.Refused, time.Now()
	}
	if p.fenced {
		p.fence, p.fenced = c.seq, false
	}
	c.tidy(rt.key, p)
	cn := &conn1{
		c: h1.New(nc, c.profile.HTTP.H1), nc: nc, tls: st, seq: c.seq, openedAt: time.Now(),
	}
	c.mu.Unlock()
	return lease{h1: cn}, nil
}

// forget drops what the client learned of p's origin once ConnPolicy.ForgetAfter says so.
func (c *Client) forget(p *pool) {
	now := time.Now()
	after := c.profile.HTTP.Conn.ForgetAfter
	if after > 0 && p.refused && len(p.idle) == 0 && len(p.h2) == 0 &&
		now.Sub(p.usedAt) >= after {
		p.refused, p.offer = false, wiredin.RefusalKeepOffering
	}
	p.usedAt = now
}

// startRequest has cn send its short TCP keep-alive probes, and the long ones of
// ConnPolicy.LongKeepAlive should its request take that long.
func (c *Client) startRequest(cn *conn1) {
	conn := c.profile.HTTP.Conn
	long := conn.LongKeepAlive
	if long == nil {
		return
	}
	if cn.slowed.Swap(false) {
		setKeepAlive(cn.nc, dial.KeepAlive(conn, conn.TCPKeepAlive))
	}
	cn.slow = time.AfterFunc(long.After, func() {
		cn.slowed.Store(true)
		setKeepAlive(cn.nc, dial.KeepAlive(conn, long.Idle))
	})
}

// endRequest stops what startRequest left running.
func (cn *conn1) endRequest() {
	if cn.slow != nil {
		cn.slow.Stop()
	}
}

// refuse has the hellos to k's origin offer what mode says from now on. fenced keeps the
// next connection to it from later requests.
func (c *Client) refuse(k poolKey, mode wiredin.RefusalMode, fenced bool) {
	if mode == wiredin.RefusalKeepOffering {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		p := c.pool(k)
		p.refused, p.offer, p.fenced, p.usedAt = true, mode, fenced, time.Now()
	}
}

// connect dials the route and, for https, runs p's TLS over it, with the ALPN
// protocols offer leaves in the hello.
func (c *Client) connect(
	ctx context.Context, rt route, p wiredin.Profile, offer wiredin.RefusalMode,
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
	uc, err := wiredin.UClient(ck, cfg, p, opts...)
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
	cn.endRequest()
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
		cn.timer = time.AfterFunc(idle, func() { c.expire(k, cn, gen, c.end) })
	}
	c.watch(k, cn)
	p.idle = append(p.idle, cn)
	c.mu.Unlock()
}

// unseen reports whether a method request goes out on the parked cn without a look at whether
// the server closed it (HangupUnseen).
func (c *Client) unseen(cn *conn1, method string) bool {
	return c.profile.HTTP.Conn.Hangup == wiredin.HangupUnseen &&
		(method == http.MethodGet || time.Since(cn.parkedAt) < _unseenIdle)
}

// watch has the parked cn end as ConnPolicy.Hangup says once the server closes it. The
// client's lock is held.
func (c *Client) watch(k poolKey, cn *conn1) {
	gen := cn.gen
	switch c.profile.HTTP.Conn.Hangup {
	case wiredin.HangupAtOnce:
		cn.c.Watch(func() { c.expire(k, cn, gen, func(cn *conn1) { cn.c.Close() }) })
	case wiredin.HangupReset:
		cn.c.Watch(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			cn.dead = cn.dead || cn.gen == gen
		})
	}
}

// end closes an h1 connection for no fault of the server's, as ConnPolicy.CloseResets says.
func (c *Client) end(cn *conn1) {
	if c.profile.HTTP.Conn.CloseResets {
		wire.ResetOnClose(cn.nc)
	}
	cn.c.Close()
}

// expire has end close a parked h1 connection whose idle timeout passed, or which the server
// closed, unless it left the idle list since.
func (c *Client) expire(k poolKey, cn *conn1, gen uint64, end func(*conn1)) {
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
		end(cn)
	}
}

// sweepDue reports whether ConnPolicy.IdleCheckEvery passed since the last check, and starts
// a new one when it did.
func (c *Client) sweepDue() bool {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.sweptAt) < c.profile.HTTP.Conn.IdleCheckEvery {
		return false
	}
	c.sweptAt = now
	return true
}

// sweep closes the connections without requests that are past their idle timeout or
// ConnPolicy.MaxAge, and resets those HangupReset found dead, in the pools in reports true for.
func (c *Client) sweep(in func(poolKey) bool) {
	var (
		h1s []*conn1
		h2s []*conn2
	)
	now := time.Now()
	h1Limit := c.profile.HTTP.Conn.IdleTimeout
	aged := func(opened time.Time) bool {
		limit := c.profile.HTTP.Conn.MaxAge
		return limit > 0 && now.Sub(opened) >= limit
	}
	c.mu.Lock()
	for k, p := range c.pools {
		if !in(k) {
			continue
		}
		p.idle = slices.DeleteFunc(p.idle, func(cn *conn1) bool {
			if now.Sub(cn.parkedAt) < h1Limit && !aged(cn.openedAt) && !cn.dead {
				return false
			}
			if cn.dead {
				wire.ResetOnClose(cn.nc)
			}
			cn.unpark()
			h1s = append(h1s, cn)
			return true
		})
		p.h2 = slices.DeleteFunc(p.h2, func(cn *conn2) bool {
			limit, limited := c.h2Idle()
			idle := limited && now.Sub(cn.idleSince) >= limit
			if cn.active > 0 || !idle && !aged(cn.openedAt) {
				return false
			}
			h2s = append(h2s, cn)
			return true
		})
		c.tidy(k, p)
	}
	c.mu.Unlock()
	c.closeAll(h1s, h2s)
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
	c.remember(cn)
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

// remember keeps that cn's origin allows WebSockets over h2, where the client goes by it. The
// client's lock is held.
func (c *Client) remember(cn *conn2) {
	if w := c.profile.HTTP.WebSocket; w != nil && w.H2 != nil && w.H2.Remembers &&
		!c.closed && cn.c.Tunnels() {
		c.pool(cn.key).tunnels = true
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
	c.mu.Unlock()
	c.retire(cn, abort)
	return true
}

// retire gives cn no more streams and closes it once it carries none; an abort then sends
// neither GOAWAY nor close_notify.
func (c *Client) retire(cn *conn2, abort bool) {
	c.mu.Lock()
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
}

// streamFailed retires cn when H2Stack.ResetRetires says that err, which ended one of its
// streams, does.
func (c *Client) streamFailed(cn *conn2, err error) {
	if !c.profile.HTTP.H2.ResetRetires {
		return
	}
	if _, ok := errors.AsType[*wire.HeldBodyError](err); ok {
		c.retire(cn, false)
		return
	}
	if se, ok := errors.AsType[*StreamError](err); ok && se.Code != ErrCodeRefusedStream {
		c.retire(cn, false)
	}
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
	if len(p.h2) == 0 && len(p.idle) == 0 && p.dialing == nil && !p.refused && !p.tunnels {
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
