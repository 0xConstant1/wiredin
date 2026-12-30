// Package layout merges a client's header template with the caller's fields into the order
// and case the client puts on the wire.
package layout

import (
	"slices"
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
// An entry whose OnCaller rewrites the caller's value merges the caller's fields of its
// name into one, where the first of them goes: CallerOverride writes the entry's value
// (pinned, under the template's name), CallerAppend the caller's values as .NET rewrites
// them, joined, and then the entry's items they lack. With no computed value, CallerOverride
// leaves them be.
//
// The fields that neighbouring Hashed entries write leave in a CoreFoundation dictionary's order,
// as if set in the order above.
//
// With no caller slot the caller's fields go last. A computed value the template does not
// name and the caller did not send goes first for Host and last for the others, so an
// empty template yields Host and then the caller's order.
func Merge(dst []field, t wiredin.HeaderTemplate, caller, computed []field) []field {
	// marks says what becomes of each caller field; most requests fit in small.
	var small [32]mark
	var marks []mark
	if len(caller) <= len(small) {
		marks = small[:len(caller)]
	} else {
		marks = make([]mark, len(caller))
	}
	slot := false
	for _, tf := range t {
		if tf.Name == "" {
			slot = true
			continue
		}
		rewrite := rewrites(tf, computed)
		first := true
		for i, f := range caller {
			if !strings.EqualFold(f.Name, tf.Name) {
				continue
			}
			switch {
			case places(tf):
				marks[i] = _placed
			case rewrite && first:
				marks[i] = _rewritten
			case rewrite:
				marks[i] = _merged
			}
			first = false
		}
	}

	for _, c := range computed {
		if isHost(c.Name) && unnamed(t, caller, c.Name) {
			dst = append(dst, c)
		}
	}
	run := -1 // where the Hashed fields begin, or -1 outside them
	for _, tf := range t {
		switch {
		case tf.Hashed && run < 0:
			run = len(dst)
		case !tf.Hashed && run >= 0:
			hashOrder(dst[run:])
			run = -1
		}
		switch {
		case tf.Name == "":
			dst = appendUnplaced(dst, t, caller, computed, marks)
		case has(caller, tf.Name):
			switch {
			case !places(tf):
			case rewrites(tf, computed):
				dst = append(dst, rewritten(tf, firstNamed(caller, tf.Name), caller, computed))
			default:
				dst = appendNamed(dst, caller, tf.Name)
			}
		case tf.Kind == wiredin.FieldComputed:
			if c, ok := computedValue(computed, tf.Name); ok {
				dst = append(dst, field{Name: tf.Name, Value: c})
			}
		case tf.Kind == wiredin.FieldDefault:
			dst = append(dst, field{Name: tf.Name, Value: tf.Value})
		}
	}
	if run >= 0 {
		hashOrder(dst[run:])
	}
	if !slot {
		dst = appendUnplaced(dst, t, caller, computed, marks)
	}
	for _, c := range computed {
		if !isHost(c.Name) && unnamed(t, caller, c.Name) {
			dst = append(dst, c)
		}
	}
	return dst
}

// ForScheme returns t as it is over scheme, https or http: t itself unless http changes it.
func ForScheme(t wiredin.HeaderTemplate, scheme string) wiredin.HeaderTemplate {
	if scheme != "http" || !slices.ContainsFunc(t, func(f wiredin.TemplateField) bool {
		return f.Secure || f.Plain != ""
	}) {
		return t
	}
	out := make(wiredin.HeaderTemplate, 0, len(t))
	for _, f := range t {
		switch {
		case f.Secure && f.Pin:
			// The caller's keeps the place.
			f = wiredin.TemplateField{Name: f.Name, Kind: wiredin.FieldCaller, Hashed: f.Hashed}
		case f.Secure:
			continue
		case f.Plain != "":
			f.Value = f.Plain
		}
		out = append(out, f)
	}
	return out
}

// mark is what becomes of a caller field.
type mark uint8

const (
	_unplaced  mark = iota // the caller slot writes it
	_placed                // an entry writes it at the entry's place
	_rewritten             // the caller slot writes it with the entry's rewritten value
	_merged                // merged into the first caller field of its name
)

// rewrites reports whether tf changes the value of a caller's field of its name.
func rewrites(tf wiredin.TemplateField, computed []field) bool {
	switch tf.OnCaller {
	case wiredin.CallerAppend:
		return true
	case wiredin.CallerOverride:
		if tf.Kind == wiredin.FieldComputed {
			_, ok := computedValue(computed, tf.Name)
			return ok
		}
		return true
	}
	return false
}

// rewritten is the one field tf writes for the caller's fields of its name, the first
// of which is first.
func rewritten(tf wiredin.TemplateField, first field, caller, computed []field) field {
	if tf.OnCaller == wiredin.CallerOverride {
		name := first.Name
		if tf.Pin {
			name = tf.Name
		}
		if tf.Kind == wiredin.FieldComputed {
			v, _ := computedValue(computed, tf.Name)
			return field{Name: name, Value: v}
		}
		return field{Name: name, Value: tf.Value}
	}
	var out, tokens []string
	for _, f := range caller {
		if !strings.EqualFold(f.Name, tf.Name) {
			continue
		}
		items, ok := parseQualities(f.Value)
		if !ok {
			if len(out) == 0 || strings.Trim(f.Value, ", \t") != "" {
				out = append(out, f.Value)
			}
			continue
		}
		for _, item := range items {
			out = append(out, item.String())
			tokens = append(tokens, item.token)
		}
	}
	for item := range strings.SplitSeq(tf.Value, ",") {
		item = strings.TrimSpace(item)
		tok, _, _ := strings.Cut(item, ";")
		tok = strings.TrimSpace(tok)
		if item == "" || slices.ContainsFunc(tokens, func(t string) bool {
			return strings.EqualFold(t, tok)
		}) {
			continue
		}
		out = append(out, item)
	}
	return field{Name: first.Name, Value: strings.Join(out, ", ")}
}

func computedValue(computed []field, name string) (string, bool) {
	for _, c := range computed {
		if strings.EqualFold(c.Name, name) {
			return c.Value, true
		}
	}
	return "", false
}

func firstNamed(caller []field, name string) field {
	for _, f := range caller {
		if strings.EqualFold(f.Name, name) {
			return f
		}
	}
	return field{}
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

func appendUnplaced(dst []field, t wiredin.HeaderTemplate, caller, computed []field,
	marks []mark,
) []field {
	for i, f := range caller {
		switch marks[i] {
		case _unplaced:
			dst = append(dst, f)
		case _rewritten:
			dst = append(dst, rewritten(entry(t, f.Name), f, caller, computed))
		}
	}
	return dst
}

// entry returns the template's entry named name.
func entry(t wiredin.HeaderTemplate, name string) wiredin.TemplateField {
	for _, tf := range t {
		if strings.EqualFold(tf.Name, name) {
			return tf
		}
	}
	return wiredin.TemplateField{}
}

// HasToken reports whether a field named name lists token in its comma-separated value.
func HasToken(h []field, name, token string) bool {
	for _, f := range h {
		if !strings.EqualFold(f.Name, name) {
			continue
		}
		for t := range strings.SplitSeq(f.Value, ",") {
			if strings.EqualFold(strings.Trim(t, " \t"), token) {
				return true
			}
		}
	}
	return false
}

// ExpectsContinue reports whether h carries Expect: 100-continue.
func ExpectsContinue(h []field) bool { return HasToken(h, "Expect", "100-continue") }
