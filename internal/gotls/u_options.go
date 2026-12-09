package tls

import "slices"

// USetServerSchemes lets the server sign a TLS 1.3 handshake with schemes
// the ClientHello does not offer.
func (c *Conn) USetServerSchemes(schemes []SignatureScheme) {
	c.u.serverSchemes = slices.Clone(schemes)
}

// uServerSchemes is what the server may sign a TLS 1.3 handshake with,
// before what the stack knows narrows it: the hello's offer, and any
// schemes USetServerSchemes added.
func (c *Conn) uServerSchemes(offered []SignatureScheme) []SignatureScheme {
	if c.u == nil || len(c.u.serverSchemes) == 0 {
		return offered
	}
	return append(slices.Clip(offered), c.u.serverSchemes...)
}

// USetClientRandom has the first handshake's ClientHello carry random.
func (c *Conn) USetClientRandom(random []byte) {
	c.u.random = slices.Clone(random)
}
