package wiredin

import (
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
