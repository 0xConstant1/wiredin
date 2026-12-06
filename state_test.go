package wiredin

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"

	gotls "github.com/0xConstant1/wiredin/internal/gotls"
)

func TestStateFieldsConverted(t *testing.T) {
	var s gotls.ConnectionState
	v := reflect.ValueOf(&s).Elem()
	for i := range v.NumField() {
		f := v.Field(i)
		if !v.Type().Field(i).IsExported() {
			continue
		}
		switch f.Kind() {
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			f.SetUint(1)
		case reflect.String:
			f.SetString("x")
		case reflect.Slice:
			f.Set(reflect.MakeSlice(f.Type(), 1, 1))
		default:
			t.Fatalf("unhandled kind for %s", v.Type().Field(i).Name)
		}
	}
	out := reflect.ValueOf(convertState(s))
	for i := range out.NumField() {
		if out.Type().Field(i).IsExported() && out.Field(i).IsZero() {
			t.Errorf("ConnectionState.%s not converted", out.Type().Field(i).Name)
		}
	}
}

func TestConvertErrorAlert(t *testing.T) {
	inner := errors.New("inner")
	err := convertError(fmt.Errorf("handshake: %w%.0w", inner, gotls.AlertError(40)))
	var a tls.AlertError
	if !errors.As(err, &a) || a != 40 {
		t.Fatalf("alert = %v in %v", a, err)
	}
	if !errors.Is(err, inner) || err.Error() != "handshake: inner" {
		t.Fatalf("lost the original error: %v", err)
	}
	if convertError(io.EOF) != io.EOF {
		t.Fatal("plain errors must pass through unchanged")
	}
}

func TestUnexportedFields(t *testing.T) {
	var st tls.ConnectionState
	if !setUnexported(&st, "ekm", func(string, []byte, int) ([]byte, error) { return []byte{1}, nil }) {
		t.Fatal("crypto/tls.ConnectionState has no ekm field of the exporter's type")
	}
	if b, _ := st.ExportKeyingMaterial("", nil, 1); len(b) != 1 {
		t.Fatal("the exporter set is not the one ConnectionState calls")
	}
	type key struct{}
	var cri tls.CertificateRequestInfo
	if !setUnexported(&cri, "ctx", context.Context(context.WithValue(context.Background(), key{}, 1))) || cri.Context().Value(key{}) != 1 {
		t.Fatal("crypto/tls.CertificateRequestInfo has no ctx field that Context returns")
	}
	if setUnexported(&cri, "ctx", "not a context") {
		t.Fatal("set a field of another type")
	}
}
