package godebug

import "testing"

func TestGodebugParse(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0,tlssha1=1")
	if v := New("tlsmlkem").Value(); v != "0" {
		t.Fatalf("tlsmlkem=%q", v)
	}
	s := New("#tlssha1")
	if s.Value() != "1" || s.Name() != "tlssha1" || s.String() != "tlssha1=1" {
		t.Fatalf("%q %q %q", s.Value(), s.Name(), s.String())
	}
	if v := New("x").Value(); v != "" {
		t.Fatalf("x=%q", v)
	}
}

func TestGodebugFollowsEnv(t *testing.T) {
	s := New("tlsmlkem")
	t.Setenv("GODEBUG", "tlsmlkem=0")
	if s.Value() != "0" {
		t.Fatal("first value")
	}
	t.Setenv("GODEBUG", "tlsmlkem=0,tlsmlkem=1")
	if s.Value() != "1" {
		t.Fatal("the last setting should win")
	}
}
