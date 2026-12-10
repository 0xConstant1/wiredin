package main

import (
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// probe is how one port behaves. A client that agrees on HTTP/1.1 gets
// plain HTTP/1.1 on any port; the twists act on HTTP/2.
type probe struct {
	protos        []string // ALPN the server accepts, in preference order
	settings      []http2.Setting
	settingsDelay time.Duration
	twist         twist
	closeEach     bool // HTTP/1.1: Connection: close on every response
}

// twist is what an HTTP/2 probe does to the first response, or around it.
type twist int

const (
	twistNone twist = iota
	// twistTableSize sends SETTINGS_HEADER_TABLE_SIZE=1024 in the same
	// write as the first response's last DATA, just ahead of it.
	twistTableSize
	// twistGoAway sends GOAWAY naming the first stream in the same write
	// as the first response's last DATA, just ahead of it, so the client
	// learns of it before the response ends.
	twistGoAway
	// twistMalformed sends the first response's body without END_STREAM,
	// then a SETTINGS frame of 5 octets (a FRAME_SIZE_ERROR), and nothing
	// more on that stream.
	twistMalformed
	// twistPush sends a PUSH_PROMISE for /pushed ahead of the first
	// response; the pushed stream gets nothing more.
	twistPush
	// twistRefuse resets the first stream with REFUSED_STREAM, answers the
	// second, and on the third stream's HEADERS closes the TCP connection
	// without a word, as a connection gone stale in a pool looks.
	twistRefuse
)

var (
	_h2AndH1 = []string{"h2", "http/1.1"}
	_h1Only  = []string{"http/1.1"}

	_settings = []http2.Setting{{ID: http2.SettingMaxConcurrentStreams, Val: 100}}
)

// _probes says what each port serves.
var _probes = map[int]probe{
	8470: {protos: _h2AndH1, settings: _settings},
	8471: {protos: _h2AndH1, settings: _settings, settingsDelay: 500 * time.Millisecond},
	8472: {
		protos:   _h2AndH1,
		settings: []http2.Setting{{ID: http2.SettingHeaderTableSize, Val: 0}, {ID: http2.SettingMaxConcurrentStreams, Val: 100}},
		twist:    twistTableSize,
	},
	8473: {protos: _h2AndH1, settings: _settings, twist: twistGoAway},
	8474: {protos: _h2AndH1, settings: _settings, twist: twistMalformed},
	8475: {protos: _h2AndH1, settings: _settings, twist: twistPush},
	8476: {protos: _h1Only, closeEach: true},
	8477: {protos: _h1Only},
	8478: {protos: _h2AndH1, settings: _settings},
	8479: {protos: _h2AndH1, settings: _settings, twist: twistRefuse},
}

const (
	// _bigPrefix paths get a _bigSize body; others get "ok\n".
	_bigPrefix = "/big"
	_bigSize   = 4 << 20
)

func responseBody(path string) []byte {
	if strings.HasPrefix(path, _bigPrefix) {
		return make([]byte, _bigSize)
	}
	return []byte("ok\n")
}
