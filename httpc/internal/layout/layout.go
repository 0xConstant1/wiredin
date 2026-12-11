// Package layout merges a client's header template with the caller's fields into the order
// and case the client puts on the wire.
package layout

import (
	"strings"

	"github.com/0xConstant1/wiredin"
)

type field = wiredin.HeaderField

// Merge appends a request's header fields to dst in wire order and case, and returns the
// extended slice.
//
// caller is the caller's fields in its order and case. computed holds the values the
// request determines (Host, Content-Length, Transfer-Encoding), each present only when it
// applies. The template places them:
//
//   - The caller slot holds the caller's fields that no entry places, in order.
//   - A named FieldCaller, or a pinned entry, places the caller's fields of its name: it
//     writes them at its place.
//   - An unpinned FieldComputed or FieldDefault whose header the caller sent writes
//     nothing, and the caller's fields stay in the caller's order.
//   - Otherwise FieldComputed writes the computed value under the template's name,
//     FieldDefault writes Value, and a named FieldCaller writes nothing.
//
// With no caller slot the caller's fields go last. A computed value the template does not
// name and the caller did not send goes first for Host and last for the others, so an
// empty template yields Host and then the caller's order.
func Merge(dst []field, t wiredin.HeaderTemplate, caller, computed []field) []field {
	// placed marks the caller's fields an entry places; most requests fit in small.
	var small [32]bool
	var placed []bool
	if len(caller) <= len(small) {
		placed = small[:len(caller)]
	} else {
		placed = make([]bool, len(caller))
	}
	slot := false
	for _, tf := range t {
		if tf.Name == "" {
			slot = true
			continue
		}
		if !places(tf) {
			continue
		}
		for i, f := range caller {
			if strings.EqualFold(f.Name, tf.Name) {
				placed[i] = true
			}
		}
	}

	for _, c := range computed {
		if isHost(c.Name) && unnamed(t, caller, c.Name) {
			dst = append(dst, c)
		}
	}
	for _, tf := range t {
		switch {
		case tf.Name == "":
			dst = appendUnplaced(dst, caller, placed)
		case has(caller, tf.Name):
			if places(tf) {
				dst = appendNamed(dst, caller, tf.Name)
			}
		case tf.Kind == wiredin.FieldComputed:
			for _, c := range computed {
				if strings.EqualFold(c.Name, tf.Name) {
					dst = append(dst, field{Name: tf.Name, Value: c.Value})
				}
			}
		case tf.Kind == wiredin.FieldDefault:
			dst = append(dst, field{Name: tf.Name, Value: tf.Value})
		}
	}
	if !slot {
		dst = appendUnplaced(dst, caller, placed)
	}
	for _, c := range computed {
		if !isHost(c.Name) && unnamed(t, caller, c.Name) {
			dst = append(dst, c)
		}
	}
	return dst
}

// MergeH2 is Merge for HTTP/2: names are lowercased, and Host (which becomes :authority)
// and the connection-specific fields of RFC 9113 8.2.2 are dropped.
func MergeH2(dst []field, t wiredin.HeaderTemplate, caller, computed []field) []field {
	start := len(dst)
	merged := Merge(dst, t, caller, computed)
	out := merged[:start]
	for _, f := range merged[start:] {
		name := strings.ToLower(f.Name)
		if name == "host" || isConnectionSpecific(name, f.Value) {
			continue
		}
		out = append(out, field{Name: name, Value: f.Value})
	}
	return out
}

func isConnectionSpecific(lower, value string) bool {
	switch lower {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
		return true
	case "te":
		return !strings.EqualFold(value, "trailers")
	}
	return false
}

// places reports whether a named entry writes the caller's header of its name at its place.
func places(tf wiredin.TemplateField) bool { return tf.Kind == wiredin.FieldCaller || tf.Pin }

func isHost(name string) bool { return strings.EqualFold(name, "host") }

// unnamed reports whether neither the template nor the caller names the header.
func unnamed(t wiredin.HeaderTemplate, caller []field, name string) bool {
	for _, tf := range t {
		if strings.EqualFold(tf.Name, name) {
			return false
		}
	}
	return !has(caller, name)
}

func has(fields []field, name string) bool {
	for _, f := range fields {
		if strings.EqualFold(f.Name, name) {
			return true
		}
	}
	return false
}

func appendNamed(dst, caller []field, name string) []field {
	for _, f := range caller {
		if strings.EqualFold(f.Name, name) {
			dst = append(dst, f)
		}
	}
	return dst
}

func appendUnplaced(dst, caller []field, placed []bool) []field {
	for i, f := range caller {
		if !placed[i] {
			dst = append(dst, f)
		}
	}
	return dst
}
