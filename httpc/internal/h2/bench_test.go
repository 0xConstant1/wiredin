package h2

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/0xConstant1/wiredin"
)

// cycle is an endless reader that repeats one frame.
type cycle struct {
	b   []byte
	off int
}

func (c *cycle) Read(p []byte) (int, error) {
	n := copy(p, c.b[c.off:])
	c.off = (c.off + n) % len(c.b)
	return n, nil
}

// BenchmarkDataHandoff compares the two ways a reader can hand a DATA payload to the loop
// when the Framer reuses its buffer. copy: the reader clones each payload and goes on
// reading; the loop queues the clone. ack: the reader hands the Framer's buffer over and
// waits; the loop copies it into a reused buffer and acks. Both then copy into the
// caller's buffer, as body.Read does.
func BenchmarkDataHandoff(b *testing.B) {
	var frame bytes.Buffer
	payload := make([]byte, _defaultMaxFrame)
	if err := http2.NewFramer(&frame, nil).WriteData(1, false, payload); err != nil {
		b.Fatal(err)
	}
	const keep = 64 // payloads the body holds at once, about a 1 MiB window

	b.Run("copy", func(b *testing.B) {
		fr := http2.NewFramer(nil, &cycle{b: frame.Bytes()})
		ch := make(chan []byte)
		go func() {
			for range b.N {
				f, err := fr.ReadFrame()
				if err != nil {
					panic(err)
				}
				ch <- bytes.Clone(f.(*http2.DataFrame).Data())
			}
		}()
		var held [keep][]byte
		user := make([]byte, _defaultMaxFrame)
		b.SetBytes(_defaultMaxFrame)
		b.ReportAllocs()
		for i := range b.N {
			p := <-ch
			held[i%keep] = p
			copy(user, p)
		}
	})

	// copy-pooled is copy with the clone taken from a pool and returned once read, which
	// separates the cost of allocating from the cost of the hand-off.
	b.Run("copy-pooled", func(b *testing.B) {
		pool := sync.Pool{New: func() any { return new([_defaultMaxFrame]byte) }}
		fr := http2.NewFramer(nil, &cycle{b: frame.Bytes()})
		ch := make(chan *[_defaultMaxFrame]byte)
		go func() {
			for range b.N {
				f, err := fr.ReadFrame()
				if err != nil {
					panic(err)
				}
				p := pool.Get().(*[_defaultMaxFrame]byte)
				copy(p[:], f.(*http2.DataFrame).Data())
				ch <- p
			}
		}()
		var held [keep]*[_defaultMaxFrame]byte
		user := make([]byte, _defaultMaxFrame)
		b.SetBytes(_defaultMaxFrame)
		b.ReportAllocs()
		for i := range b.N {
			p := <-ch
			if old := held[i%keep]; old != nil {
				pool.Put(old)
			}
			held[i%keep] = p
			copy(user, p[:])
		}
	})

	b.Run("ack", func(b *testing.B) {
		fr := http2.NewFramer(nil, &cycle{b: frame.Bytes()})
		ch := make(chan []byte)
		ack := make(chan struct{})
		go func() {
			for range b.N {
				f, err := fr.ReadFrame()
				if err != nil {
					panic(err)
				}
				ch <- f.(*http2.DataFrame).Data()
				<-ack
			}
		}()
		var ring [keep][_defaultMaxFrame]byte
		user := make([]byte, _defaultMaxFrame)
		b.SetBytes(_defaultMaxFrame)
		b.ReportAllocs()
		for i := range b.N {
			p := <-ch
			n := copy(ring[i%keep][:], p)
			ack <- struct{}{}
			copy(user, ring[i%keep][:n])
		}
	})
}

// BenchmarkConnDownload measures a 1 MiB response through the whole connection: reader,
// loop, body and the WINDOW_UPDATEs back, over a net.Pipe.
func BenchmarkConnDownload(b *testing.B) {
	const size = 1 << 20
	stack := plain(func(s *wiredin.H2Stack) {
		s.Settings = []wiredin.H2Setting{{ID: wiredin.SettingInitialWindowSize, Value: 16 << 20}}
		s.ConnWindowIncrement = 16<<20 - _defaultWindow
	})
	cnc, snc := net.Pipe()
	ids := make(chan uint32)
	go func() {
		defer close(ids)
		io.ReadFull(snc, make([]byte, len(_clientPreface)))
		fr := http2.NewFramer(nil, snc)
		fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				return
			}
			if h, ok := f.(*http2.MetaHeadersFrame); ok {
				ids <- h.StreamID
			}
		}
	}()
	wrote := make(chan struct{})
	go func() {
		defer close(wrote)
		fw := http2.NewFramer(snc, nil)
		var hb bytes.Buffer
		hpack.NewEncoder(&hb).WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		payload := make([]byte, _defaultMaxFrame)
		if fw.WriteSettings() != nil {
			return
		}
		for id := range ids {
			fw.WriteHeaders(http2.HeadersFrameParam{
				StreamID: id, BlockFragment: hb.Bytes(), EndHeaders: true,
			})
			for sent := 0; sent < size; sent += len(payload) {
				if fw.WriteData(id, sent+len(payload) == size, payload) != nil {
					return
				}
			}
		}
	}()
	c := New(cnc, stack, time.Hour, nil)
	buf := make([]byte, 32<<10)
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if !c.Reserve() {
			b.Fatal("Reserve() = false")
		}
		resp, err := c.RoundTrip(context.Background(), get("/"))
		if err != nil {
			b.Fatal(err)
		}
		if n, err := io.CopyBuffer(io.Discard, struct{ io.Reader }{resp.Body}, buf); err != nil ||
			n != size {
			b.Fatalf("read %d, %v", n, err)
		}
		resp.Body.Close()
	}
	b.StopTimer()
	c.Close()
	snc.Close()
	<-wrote
}
