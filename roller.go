package wiredin

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
)

// Roller dials with the first of its profiles that completes a handshake,
// and tries the one that last worked for an address first.
type Roller struct {
	profiles []Profile
	opts     []Option
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)

	mu      sync.Mutex
	working map[string]int
}

// NewRoller returns a Roller that tries profiles in order.
func NewRoller(profiles ...Profile) *Roller {
	var d net.Dialer
	return &Roller{profiles: profiles, dial: d.DialContext, working: map[string]int{}}
}

// rollerMaxAddrs bounds the addresses a Roller remembers.
const rollerMaxAddrs = 1024

// WithOptions sets the Options every dial passes to UClient, and returns r.
func (r *Roller) WithOptions(opts ...Option) *Roller {
	r.opts = opts
	return r
}

func (r *Roller) remember(key string, i int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.working[key]; !ok && len(r.working) >= rollerMaxAddrs {
		clear(r.working)
	}
	r.working[key] = i
}

func (r *Roller) forget(key string) {
	r.mu.Lock()
	delete(r.working, key)
	r.mu.Unlock()
}

// Dial connects to addr as DialContext does with each profile in turn and
// returns the first connection that handshakes, or the last error. A failed
// TCP dial ends it at once: no profile can help with that.
func (r *Roller) Dial(ctx context.Context, network, addr string, config *tls.Config) (*UConn, error) {
	if len(r.profiles) == 0 {
		return nil, errors.New("wiredin: Roller has no profiles")
	}
	config, err := dialConfig(config, addr)
	if err != nil {
		return nil, err
	}
	key := network + " " + addr
	r.mu.Lock()
	first, ok := r.working[key]
	r.mu.Unlock()
	order := make([]int, 0, len(r.profiles))
	if ok {
		order = append(order, first)
	}
	for i := range r.profiles {
		if !ok || i != first {
			order = append(order, i)
		}
	}
	for _, i := range order {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		nc, dialErr := r.dial(ctx, network, addr)
		if dialErr != nil {
			return nil, dialErr
		}
		var c *UConn
		if c, err = handshake(ctx, nc, config, r.profiles[i], r.opts...); err == nil {
			r.remember(key, i)
			return c, nil
		}
		if ok && i == first {
			r.forget(key)
		}
	}
	return nil, err
}
