package wiredin

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
)

// Roller dials with the first of its profiles that completes a handshake,
// and tries the one that last worked for an address first.
type Roller struct {
	profiles []Profile

	mu      sync.Mutex
	working map[string]int
}

// NewRoller returns a Roller that tries profiles in order.
func NewRoller(profiles ...Profile) *Roller {
	return &Roller{profiles: profiles, working: map[string]int{}}
}

// Dial connects to addr as DialContext does with each profile in turn and
// returns the first connection that handshakes, or the last error.
func (r *Roller) Dial(ctx context.Context, network, addr string, config *tls.Config) (*UConn, error) {
	if len(r.profiles) == 0 {
		return nil, errors.New("wiredin: Roller has no profiles")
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
	var err error
	for _, i := range order {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var c *UConn
		if c, err = DialContext(ctx, network, addr, config, r.profiles[i]); err == nil {
			r.mu.Lock()
			r.working[key] = i
			r.mu.Unlock()
			return c, nil
		}
	}
	return nil, err
}
