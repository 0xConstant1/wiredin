package godebug

import (
	"sync"
	"testing"
)

func TestGodebugConcurrent(t *testing.T) {
	t.Setenv("GODEBUG", "utlstest=1")
	s := New("utlstest")
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 1000 {
				if v := s.Value(); v != "1" {
					t.Errorf("Value() = %q", v)
					return
				}
			}
		})
	}
	wg.Wait()
	if snapshot.Load() == nil {
		t.Error("no settings snapshot")
	}
}
