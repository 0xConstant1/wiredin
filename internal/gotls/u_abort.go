package tls

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// uAbortWait is how long an aborted handshake gets to send its alerts before
// the socket closes under it: a callback or a write may be stuck.
const uAbortWait = 250 * time.Millisecond

// uFirstHandshake lets Close, or a context's deadline, end the first handshake
// of a stack with CloseUserCanceled, and Close a renegotiation. The version and
// the keys the alerts go out under belong to the goroutine that runs the
// handshake, so that one sends them.
type uFirstHandshake struct {
	mu       sync.Mutex
	running  chan struct{} // closed when the handshake ends, nil when none runs
	aborted  bool
	timedOut bool // it ended on the caller's deadline and Close owes the alerts
}

func (c *Conn) uAlertsInHandshake() bool {
	return c.u != nil && c.u.stack.CloseUserCanceled && c.quic == nil
}

func uIsTimeout(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

func (c *Conn) uHandshakeStarts() {
	if !c.uAlertsInHandshake() {
		return
	}
	h := &c.u.first
	h.mu.Lock()
	h.running = make(chan struct{})
	h.mu.Unlock()
}

// uFirstHandshakeEnds sends the alerts of an aborted handshake. It returns
// err, or for an abort the error a closed socket gives.
func (c *Conn) uFirstHandshakeEnds(err error) error {
	if !c.uAlertsInHandshake() {
		return err
	}
	h := &c.u.first
	timedOut := uIsTimeout(err)
	h.mu.Lock()
	aborted := h.aborted
	h.timedOut = timedOut && !aborted
	h.mu.Unlock()
	if timedOut && aborted {
		c.uSendHandshakeClose()
		err = uClosedError(err)
	}
	c.uHandshakeStops(err)
	return err
}

// uRenegotiationEnds sends close_notify for a renegotiation Close aborted: the
// JDK warns of user_canceled only before the first handshake ends.
func (c *Conn) uRenegotiationEnds(err error) error {
	if !c.uAlertsInHandshake() {
		return err
	}
	h := &c.u.first
	h.mu.Lock()
	aborted := h.aborted
	h.mu.Unlock()
	if aborted && uIsTimeout(err) {
		c.flush()
		c.closeNotify()
		err = uClosedError(err)
	}
	c.uHandshakeStops(err)
	return err
}

func (c *Conn) uHandshakeStops(err error) {
	h := &c.u.first
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.aborted && err == nil {
		// It completed first: a Read that ran it should see the socket close, not a timeout.
		c.conn.SetReadDeadline(time.Time{})
	}
	close(h.running)
	h.running = nil
}

func uClosedError(err error) error {
	op, ok := errors.AsType[*net.OpError](err)
	if !ok {
		return net.ErrClosed
	}
	closed := *op
	closed.Err = net.ErrClosed
	return &closed
}

// uAbortHandshake fails the read of a handshake that runs in another
// goroutine and waits until it ends, at most uAbortWait. Its writes go on, so
// the alerts follow whole records.
func (c *Conn) uAbortHandshake() {
	if !c.uAlertsInHandshake() {
		return
	}
	h := &c.u.first
	h.mu.Lock()
	running := h.running
	if running != nil {
		// Together under mu, so a handshake that this deadline ends sees aborted.
		h.aborted = true
		c.conn.SetReadDeadline(time.Unix(1, 0))
	}
	h.mu.Unlock()
	if running == nil {
		return
	}
	t := time.NewTimer(uAbortWait)
	defer t.Stop()
	select {
	case <-running:
	case <-t.C:
	}
}

// uContextDone aborts the handshake when ctx's deadline passed: a timeout, as
// the JDK's own. A cancelled one only closes the socket, as OkHttp's cancel.
func (c *Conn) uContextDone(ctx context.Context) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		c.uAbortHandshake()
	}
}

// uCloseInHandshake sends the alerts Close owes after a first handshake that
// timed out.
func (c *Conn) uCloseInHandshake() error {
	if !c.uAlertsInHandshake() {
		return nil
	}
	h := &c.u.first
	h.mu.Lock()
	owed := h.timedOut
	h.timedOut = false
	h.mu.Unlock()
	if !owed {
		return nil
	}
	return c.uSendHandshakeClose()
}

// uSendHandshakeClose sends a warning user_canceled and close_notify, as the
// JDK does at any version when its socket closes mid-handshake.
func (c *Conn) uSendHandshakeClose() error {
	c.out.Lock()
	defer c.out.Unlock()
	if c.out.err != nil {
		return nil
	}
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	// The failed handshake flushed what it buffered; the JDK writes each alert apart.
	c.buffering = false
	c.writeRecordLocked(recordTypeAlert, []byte{alertLevelWarning, byte(alertUserCanceled)})
	_, err := c.writeRecordLocked(recordTypeAlert, []byte{alertLevelWarning, byte(alertCloseNotify)})
	return err
}
