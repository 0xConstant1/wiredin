package wiredin

// Chrome returns the newest captured Chrome's TLS-over-TCP hello, which
// desktop and Android Chrome share, with its extensions shuffled per
// connection and a BoringSSL stack. Profile.Version says which version it
// is; Preset("chrome-158") pins one. Like the other browser presets it carries the
// browser's HTTP stack, for package httpc.
func Chrome() Profile { return mustPreset("chrome") }

// ChromeAndroid returns Chrome with the HTTP stack of Chrome on Android, whose
// hello is desktop Chrome's.
func ChromeAndroid() Profile {
	p := Chrome()
	p.HTTP = chromeAndroidHTTP()
	return p
}

// Edge returns the newest captured Edge's hello: Chrome's without
// trust_anchors.
func Edge() Profile { return mustPreset("edge") }

// ChromeQUIC returns the newest captured Chrome's hello over QUIC, with its
// extensions shuffled per connection and a BoringSSL stack. Use it with
// QUICClient; the transport parameters come from SetTransportParameters.
func ChromeQUIC() Profile { return mustPreset("chrome-quic") }

// Firefox returns the newest captured Firefox's hello, with an NSS stack.
func Firefox() Profile { return mustPreset("firefox") }

// Safari returns the newest captured Safari's hello, as captured on iOS,
// where every browser sends it, with BoringSSL's stack, whose match for
// Safari's TLS behaviour is unmeasured, and Safari's HTTP stack.
func Safari() Profile { return mustPreset("safari") }

// Android returns the hello of Android apps that use the platform's TLS
// (Conscrypt), as OkHttp 5 does, with OkHttp 5's HTTP stack; Version is the Android
// release. Conscrypt is BoringSSL, so the stack is BoringSSL's without Chrome's own
// False Start and chain rule. Of Conscrypt's behaviour only its close_notify, its use
// of Nagle's algorithm and its record sizes are measured.
func Android() Profile { return mustPreset("android") }
