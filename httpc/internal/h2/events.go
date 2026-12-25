package h2

import (
	"github.com/0xConstant1/wiredin"
	"github.com/0xConstant1/wiredin/httpc/internal/wire"
)

// inbound is one frame from the server, parsed by the reader into memory the machine may
// keep. A HEADERS frame and its CONTINUATIONs arrive as one decoded block. PRIORITY,
// PRIORITY_UPDATE and unknown frame types are the reader's to drop.
type inbound interface{ isInbound() }

type (
	// inSettings is a SETTINGS frame; an ACK carries no settings.
	inSettings struct {
		ack      bool
		settings []wiredin.H2Setting
	}
	// inHeaders is a response head or trailer block, decoded, pseudo-fields first.
	inHeaders struct {
		id     uint32
		fields []wiredin.HeaderField
		end    bool
	}
	// inData is a DATA frame. length is its whole payload, padding included, which is what
	// flow control counts; data is the rest.
	inData struct {
		id     uint32
		data   []byte
		length uint32
		end    bool
	}
	inWindowUpdate struct{ id, increment uint32 }
	inPing         struct {
		ack  bool
		data [8]byte
	}
	inRSTStream struct {
		id   uint32
		code wire.ErrCode
	}
	inGoAway struct {
		lastID uint32
		code   wire.ErrCode
		debug  string
	}
	// inPushPromise is a PUSH_PROMISE for stream promised. The reader still decodes its
	// header block, so that the HPACK decoder keeps the server's table.
	inPushPromise struct{ id, promised uint32 }
	// inStreamError is a frame the reader rejected for one stream, such as a malformed
	// header block.
	inStreamError struct {
		id    uint32
		code  wire.ErrCode
		cause wiredin.ConnErrorCause // 0 when no ErrorRule covers it
	}
	// inConnError is a rule the server broke that ends the connection. The reader reports
	// the ones it finds and the stack does not ignore.
	inConnError struct {
		cause  wiredin.ConnErrorCause
		code   wire.ErrCode
		reason string
		// stream is the stream of a frame that is at fault as a whole, as ErrorLinger tells
		// them apart; 0 for any other error.
		stream uint32
		// inHeaders is set when a HEADERS frame came before the reader found it.
		inHeaders bool
		// delta and window are what ErrorRule.Debug's placeholders stand for.
		delta, window int64
	}
)

// ruleFor returns what the stack does over cause.
func ruleFor(rules []wiredin.ErrorRule, cause wiredin.ConnErrorCause) wiredin.ErrorRule {
	for _, r := range rules {
		if r.Cause == cause {
			return r
		}
	}
	return wiredin.ErrorRule{Cause: cause}
}

func (inSettings) isInbound()     {}
func (inHeaders) isInbound()      {}
func (inData) isInbound()         {}
func (inWindowUpdate) isInbound() {}
func (inPing) isInbound()         {}
func (inRSTStream) isInbound()    {}
func (inGoAway) isInbound()       {}
func (inPushPromise) isInbound()  {}
func (inStreamError) isInbound()  {}
func (inConnError) isInbound()    {}

// delivery is what one stream's request, body or body pump learns from the machine.
type delivery interface{ isDelivery() }

type (
	// gotHead is the final response head; end means the response has no body.
	gotHead struct {
		id     uint32
		status int
		header []wiredin.HeaderField // regular fields in wire order
		end    bool
	}
	// gotContinue is the server's 100 (Continue).
	gotContinue struct{ id uint32 }
	// gotData is response body bytes; end means the body is complete.
	gotData struct {
		id   uint32
		data []byte
		end  bool
	}
	// gotTrailer is the trailer block, which ends the response.
	gotTrailer struct {
		id      uint32
		trailer []wiredin.HeaderField
	}
	// sendCredit is a send window opening for one stream's body, or for every stream's
	// when id is 0: a parked send may now make progress.
	sendCredit struct{ id uint32 }
	// streamClosed is a stream that finished both ways, or that we reset; its slot is free.
	streamClosed struct{ id uint32 }
	// streamFailed is a stream that ended in err: the server's RST_STREAM
	// (*wire.StreamError), a GOAWAY that left it unprocessed (*wire.GoAwayError), a stream
	// error we detected, or the end of the connection. Its slot is free.
	streamFailed struct {
		id  uint32
		err error
	}
)

func (gotHead) isDelivery()      {}
func (gotContinue) isDelivery()  {}
func (gotData) isDelivery()      {}
func (gotTrailer) isDelivery()   {}
func (sendCredit) isDelivery()   {}
func (streamClosed) isDelivery() {}
func (streamFailed) isDelivery() {}
