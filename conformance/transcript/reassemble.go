package transcript

// stream reassembles one TCP direction by sequence number: duplicate bytes
// are dropped and data after a gap waits until the gap fills.
type stream struct {
	started bool
	next    uint32            // next expected sequence number
	pending map[uint32][]byte // out-of-order segments by sequence number
}

// add takes a segment and returns whether it carried new bytes, and the
// bytes that became contiguous.
func (s *stream) add(seq uint32, data []byte) (fresh bool, ready []byte) {
	if !s.started {
		s.started, s.next = true, seq
	}
	if s.pending == nil {
		s.pending = map[uint32][]byte{}
	}
	end := seq + uint32(len(data))
	if int32(end-s.next) <= 0 {
		return false, nil
	}
	if old, ok := s.pending[seq]; ok && len(old) >= len(data) {
		return false, nil
	}
	s.pending[seq] = data
	for {
		progressed := false
		for sq, d := range s.pending {
			if int32(sq-s.next) > 0 {
				continue
			}
			delete(s.pending, sq)
			if skip := s.next - sq; int(skip) < len(d) {
				ready = append(ready, d[skip:]...)
				s.next = sq + uint32(len(d))
			}
			progressed = true
		}
		if !progressed {
			return true, ready
		}
	}
}

// syn records the initial sequence number from a SYN.
func (s *stream) syn(seq uint32) {
	s.started, s.next = true, seq+1
}
