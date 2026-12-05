// Package godebug stands in for internal/godebug: settings come from the
// binary's default GODEBUG and then $GODEBUG, re-read when it changes, the
// last setting of a name winning. Non-default use is not counted.
package godebug

import (
	"os"
	"runtime/debug"
	"strings"
	"sync"
)

type Setting struct{ name string }

// New returns the setting name; a leading "#" (an undocumented setting in
// Go) is dropped.
func New(name string) *Setting { return &Setting{strings.TrimPrefix(name, "#")} }

func (s *Setting) Name() string   { return s.name }
func (s *Setting) Value() string  { return lookup(s.name) }
func (s *Setting) String() string { return s.name + "=" + s.Value() }
func (s *Setting) IncNonDefault() {}

var (
	mu       sync.Mutex
	env      string
	settings map[string]string
)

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
	mu.Lock()
	defer mu.Unlock()
	if settings == nil || e != env {
		env = e
		settings = map[string]string{}
		parse(settings, defaults())
		parse(settings, e)
	}
	return settings[name]
}

func parse(m map[string]string, s string) {
	for _, kv := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
}
