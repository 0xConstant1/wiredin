package wiredin

import (
	"reflect"
	"unsafe"
)

// setUnexported sets the unexported field name of *p to v and reports
// whether *p has such a field of v's type. crypto/tls offers no other way to
// fill ConnectionState's exporter or CertificateRequestInfo's context;
// TestUnexportedFields fails if a Go release renames either.
func setUnexported[S, V any](p *S, name string, v V) bool {
	f := reflect.ValueOf(p).Elem().FieldByName(name)
	if !f.IsValid() || f.Type() != reflect.TypeFor[V]() {
		return false
	}
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(reflect.ValueOf(&v).Elem())
	return true
}
