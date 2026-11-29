package tool

import "testing"

func TestNilRegistrySafe(t *testing.T) {
	var r *Registry
	if got, ok := r.Get("Read"); got != nil || ok {
		t.Fatalf("nil Registry.Get = (%v, %v), want (nil, false)", got, ok)
	}
	if got := r.List(); len(got) != 0 {
		t.Fatalf("nil Registry.List = %v, want empty", got)
	}
	if got := r.Schemas(); len(got) != 0 {
		t.Fatalf("nil Registry.Schemas = %v, want empty", got)
	}
}
