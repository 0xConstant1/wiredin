package transcript

// connState is shared by a connection's two parsers.
type connState struct {
	tls13 bool // the ServerHello chose TLS 1.3
}

// tlsParser turns one direction's byte stream into record, handshake, alert
// and ccs events. In TLS 1.2, after the direction's ChangeCipherSpec, alerts
// and handshake records are encrypted and reported as "enc" events; TLS 1.3's
// compatibility ChangeCipherSpec changes nothing.
type tlsParser struct {
	dir       string
	conn      *connState
	buf       []byte
	hs        []byte // partial handshake message across records
	encrypted bool
	broken    bool
}

func (p *tlsParser) feed(b []byte) []Event {
	if p.broken {
		return nil
	}
	p.buf = append(p.buf, b...)
	var evs []Event
	for len(p.buf) >= 5 {
		typ, major := p.buf[0], p.buf[1]
		if typ < 20 || typ > 24 || major != 3 {
			p.broken = true
			return evs
		}
		n := int(p.buf[3])<<8 | int(p.buf[4])
		if len(p.buf) < 5+n {
			break
		}
		body := p.buf[5 : 5+n]
		evs = append(evs, p.record(typ, body)...)
		p.buf = p.buf[5+n:]
	}
	return evs
}

func (p *tlsParser) record(typ byte, body []byte) []Event {
	switch {
	case typ == 20:
		p.encrypted = !p.conn.tls13
		return []Event{{Dir: p.dir, Kind: "ccs"}}
	case typ == 21 && !p.encrypted && len(body) == 2:
		return []Event{{Dir: p.dir, Kind: "alert", Level: int(body[0]), Type: int(body[1])}}
	case typ == 22 && !p.encrypted:
		evs := []Event{{Dir: p.dir, Kind: "record", Type: 22, Len: len(body)}}
		p.hs = append(p.hs, body...)
		for len(p.hs) >= 4 {
			n := int(p.hs[1])<<16 | int(p.hs[2])<<8 | int(p.hs[3])
			if len(p.hs) < 4+n {
				break
			}
			if p.hs[0] == 2 && selectsTLS13(p.hs[4:4+n]) {
				p.conn.tls13 = true
			}
			evs = append(evs, Event{Dir: p.dir, Kind: "hs", Type: int(p.hs[0])})
			p.hs = p.hs[4+n:]
		}
		return evs
	case (typ == 21 || typ == 22) && p.encrypted:
		return []Event{{Dir: p.dir, Kind: "enc", Type: int(typ), Len: len(body)}}
	}
	return []Event{{Dir: p.dir, Kind: "record", Type: int(typ), Len: len(body)}}
}

// selectsTLS13 reports whether a ServerHello body has supported_versions 0x0304.
func selectsTLS13(b []byte) bool {
	if len(b) < 35 {
		return false
	}
	b = b[34:]
	sid := int(b[0])
	if len(b) < 1+sid+5 {
		return false
	}
	b = b[1+sid+3:]
	n := int(b[0])<<8 | int(b[1])
	b = b[2:]
	if len(b) < n {
		return false
	}
	for b = b[:n]; len(b) >= 4; {
		typ, l := int(b[0])<<8|int(b[1]), int(b[2])<<8|int(b[3])
		if len(b) < 4+l {
			return false
		}
		if typ == 43 && l == 2 && b[4] == 3 && b[5] == 4 {
			return true
		}
		b = b[4+l:]
	}
	return false
}
