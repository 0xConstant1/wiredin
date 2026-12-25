package main

import (
	"bytes"
	"crypto/tls"
	_ "embed"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// probe is how one port behaves. A client that agrees on HTTP/1.1 gets
// plain HTTP/1.1 on any port; the twists act on HTTP/2, but for
// twistStalePost.
type probe struct {
	protos        []string // ALPN the server accepts, in preference order
	settings      []http2.Setting
	settingsDelay time.Duration
	twist         twist
	closeEach     bool          // HTTP/1.1: Connection: close on every response
	mutePings     bool          // HTTP/2: PINGs get no ACK
	maxTLS        uint16        // the newest TLS version; 0 is crypto/tls's
	slow          time.Duration // how long each response is held back
	mute          bool          // the ClientHello gets no answer
	continues     bool          // HTTP/1.1: 100 Continue 300 ms after an Expect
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
	// twistStalePost closes the TCP connection without a word when a POST
	// arrives on a connection that already carried a request, over HTTP/2
	// or HTTP/1.1: a pooled connection gone stale under a POST.
	twistStalePost
	// twistFault answers a path under _faultPrefix with the response's
	// headers and body, then the frames of the fault it names (_faults) in
	// place of END_STREAM.
	twistFault
	// twistNoSettings answers requests without ever sending SETTINGS.
	twistNoSettings
	// twistRefuseAll resets every stream with REFUSED_STREAM.
	twistRefuseAll
	// twistFlood answers with _floodSize octets a stream, as fast as the
	// streams' windows allow, whatever the connection's.
	twistFlood
	// twistH1Required resets every stream with HTTP_1_1_REQUIRED.
	twistH1Required
	// twistShutWindow raises SETTINGS_INITIAL_WINDOW_SIZE from 0 to 65535 a
	// second after the first response.
	twistShutWindow
	// twistDrop ends the connection, close_notify and FIN, a second after its
	// first response, then waits for the client's own close.
	twistDrop
	// twistResetSecond resets the connection's second stream with
	// INTERNAL_ERROR.
	twistResetSecond
)

var (
	_h2AndH1 = []string{"h2", "http/1.1"}
	_h1Only  = []string{"http/1.1"}

	_settings = []http2.Setting{{ID: http2.SettingMaxConcurrentStreams, Val: 100}}
)

// _probes is the table in the conformance README's HTTP probes.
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
	8480: {
		protos:   _h2AndH1,
		settings: []http2.Setting{{ID: http2.SettingHeaderTableSize, Val: 65536}, {ID: http2.SettingMaxConcurrentStreams, Val: 100}},
	},
	8481: {protos: _h2AndH1, settings: _settings, twist: twistStalePost},
	8482: {protos: _h1Only, twist: twistStalePost},
	8483: {protos: _h2AndH1, settings: _settings, twist: twistFault},
	8484: {protos: _h2AndH1, settings: _settings, twist: twistNoSettings},
	8485: {protos: _h2AndH1, settings: _settings, twist: twistRefuseAll},
	8486: {
		protos:   _h2AndH1,
		settings: []http2.Setting{{ID: http2.SettingHeaderTableSize, Val: 1 << 20}, {ID: http2.SettingMaxConcurrentStreams, Val: 100}},
	},
	8487: {protos: _h2AndH1, settings: _settings},
	8488: {protos: _h2AndH1, settings: _settings, mutePings: true},
	8489: {protos: _h2AndH1, settings: _settings, twist: twistFlood},
	8490: {protos: _h2AndH1, settings: _settings, twist: twistH1Required},
	8491: {
		protos:   _h2AndH1,
		settings: []http2.Setting{{ID: http2.SettingInitialWindowSize, Val: 0}, {ID: http2.SettingMaxConcurrentStreams, Val: 100}},
		twist:    twistShutWindow,
	},
	8492: {
		protos:   _h2AndH1,
		settings: []http2.Setting{{ID: http2.SettingHeaderTableSize, Val: 1<<32 - 1}, {ID: http2.SettingMaxConcurrentStreams, Val: 100}},
	},
	8493: {protos: _h1Only, slow: 130 * time.Second},
	8494: {mute: true},
	8495: {protos: _h1Only, closeEach: true, maxTLS: tls.VersionTLS12},
	8496: {protos: _h2AndH1, settings: _settings, twist: twistDrop},
	8497: {protos: _h1Only, twist: twistDrop},
	8498: {protos: _h2AndH1, settings: _settings, twist: twistResetSecond},
	8499: {protos: _h1Only, continues: true},
}

const (
	// _bigPrefix paths get a _bigSize body; others get "ok\n".
	_bigPrefix = "/big"
	_bigSize   = 4 << 20
	// _floodSize is past every browser's stream window.
	_floodSize = 16 << 20
	// _pagePath, as a connection's first request, is the page a browser
	// fetch()es the probe's URLs from. The probe answers it as 8473 does its
	// first response, GOAWAY or Connection: close, so the fetches start a
	// connection of their own, and marks the record Page. Its icon link
	// stops the browser from asking for /favicon.ico.
	_pagePath = "/lab/page"
	// _devicePath is the same for a device no driver steers: _devicePage,
	// whose script does the fetching. _tapPrefix paths get it too, as
	// navigations of the device's user.
	_devicePath = "/lab/device"
	_tapPrefix  = "/lab/tap/"
	// _againPath is _devicePath for a second walk, of what the first leaves
	// open; _typedPrefix paths, whose address the user types, begin it.
	_againPath   = "/lab/again"
	_typedPrefix = "/lab/typed/"
	// _stalePath goes stale under a GET on 8482, as 8482 does under a POST.
	_stalePath = "/stale"
	// _h1RequiredPath resets its stream with HTTP_1_1_REQUIRED on any port.
	_h1RequiredPath = "/h1-required"
	// _navHost ends the server names of the clients that navigate.
	_navHost = "-nav.lab"
	_page    = `<!doctype html><link rel="icon" href="data:,"><title>lab</title>`
)

//go:embed device.html
var _devicePage []byte

// isPage reports whether path, as a connection's first request, loads the
// page a browser fetches from.
func isPage(path string) bool {
	return path == _pagePath || path == _devicePath || path == _againPath
}

// response is the content type and body the probe answers path with. A
// browser that navigates to it (http-<client>-nav.lab) gets the page, padded
// to _bigSize: after any other document it would ask for /favicon.ico, and
// it would download a binary one.
func response(sni, path string) (string, []byte) {
	big := strings.HasPrefix(path, _bigPrefix)
	switch {
	case path == _devicePath, path == _againPath,
		strings.HasPrefix(path, _tapPrefix), strings.HasPrefix(path, _typedPrefix):
		return "text/html; charset=utf-8", _devicePage
	case big && strings.HasSuffix(sni, _navHost):
		return "text/html", append([]byte(_page), bytes.Repeat([]byte(" "), _bigSize-len(_page))...)
	case big:
		return "text/plain", make([]byte, _bigSize)
	case path == _pagePath, strings.HasSuffix(sni, _navHost):
		return "text/html", []byte(_page)
	}
	return "text/plain", []byte("ok\n")
}
