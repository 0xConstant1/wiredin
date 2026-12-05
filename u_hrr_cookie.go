package tls

// [uTLS] Places the HelloRetryRequest cookie where the imitated client does.

// insertHRRCookie adds the cookie extension after the extension of type
// after (default key_share), or last before padding and pre_shared_key.
func insertHRRCookie(exts []TLSExtension, cookie TLSExtension, after uint16) []TLSExtension {
	if after == 0 {
		after = extensionKeyShare
	}
	at := -1
	for i, e := range exts {
		if extensionID(e) == after {
			at = i + 1
			break
		}
	}
	if at < 0 {
		at = len(exts)
		for at > 0 {
			switch exts[at-1].(type) {
			case *UtlsPaddingExtension, PreSharedKeyExtension:
				at--
				continue
			}
			break
		}
	}
	out := make([]TLSExtension, 0, len(exts)+1)
	out = append(out, exts[:at]...)
	out = append(out, cookie)
	return append(out, exts[at:]...)
}
