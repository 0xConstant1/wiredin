// Command hellocap records the first ClientHello sent to it, as hex records.
//
//	go run ./cmd/hellocap -out testdata/browsers/chrome.hex
//	chrome --headless=new --user-data-dir=<temp> https://localhost:8443/
package main

import (
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "address to listen on")
	out := flag.String("out", "hello.hex", "file to write")
	flag.Parse()
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Minute))
	raw, err := capture(ln)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*out, []byte(hex.EncodeToString(raw)+"\n"), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d bytes\n", len(raw))
}

// capture reads handshake records from the first connection on ln until
// they hold a whole message.
func capture(ln net.Listener) ([]byte, error) {
	c, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var raw, msg []byte
	for len(msg) < 4 || len(msg) < 4+(int(msg[1])<<16|int(msg[2])<<8|int(msg[3])) {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return nil, err
		}
		if hdr[0] != 0x16 {
			return nil, fmt.Errorf("record type %d is not handshake", hdr[0])
		}
		frag := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
		if _, err := io.ReadFull(c, frag); err != nil {
			return nil, err
		}
		raw = append(append(raw, hdr...), frag...)
		msg = append(msg, frag...)
	}
	return raw, nil
}
