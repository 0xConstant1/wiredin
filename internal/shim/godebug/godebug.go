// Package godebug stands in for internal/godebug: settings come from the
// binary's default GODEBUG and then $GODEBUG, re-read when it changes, the
// last setting of a name winning. Non-default use is not counted.
package godebug

import (
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
)

type Setting struct{ name string }

// New returns the setting name; a leading "#" (an undocumented setting in
// Go) is dropped.
func New(name string) *Setting { return &Setting{strings.TrimPrefix(name, "#")} }

func (s *Setting) Name() string   { return s.name }
func (s *Setting) Value() string  { return lookup(s.name) }
func (s *Setting) String() string { return s.name + "=" + s.Value() }
func (s *Setting) IncNonDefault() {}

// snapshot is the settings parsed from one $GODEBUG value; lookups read it
// without a lock and replace it when $GODEBUG changes.
type settings struct {
	env string
	m   map[string]string
}

var snapshot atomic.Pointer[settings]

var defaults = sync.OnceValue(func() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "DefaultGODEBUG" {
				return s.Value
			}
		}
	}
	return ""
})

func lookup(name string) string {
	e := os.Getenv("GODEBUG")
	cur := snapshot.Load()
	if cur == nil || cur.env != e {
		cur = &settings{env: e, m: map[string]string{}}
		parse(cur.m, defaults())
		parse(cur.m, e)
		snapshot.Store(cur)
	}
	return cur.m[name]
}

func parse(m map[string]string, s string) {
	for _, kv := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
}
