// Command hellocap records the first ClientHello sent to it, as hex records,
// and prints its JA3 and JA4. With -quic it decrypts QUIC v1 Initial packets
// instead and writes the bare ClientHello message. With -serve it answers
// every connection as a TLS server and writes each one's hello, first and
// resumed, to a directory.
//
//	go run ./cmd/hellocap -out testdata/browsers/chrome.hex
//	chrome --headless=new --user-data-dir=<temp> https://localhost:8443/
//
//	go run ./cmd/hellocap -quic -addr :8443 -out testdata/browsers/chrome-quic.hex
//	chrome --user-data-dir=<temp> --enable-quic --origin-to-force-quic-on=localhost:8443 https://localhost:8443/
//
//	go run ./cmd/hellocap -serve hellos -ca-cert ca.pem -ca-key ca.key -addr :8443
//	curl --cacert ca.pem https://hello-curl.lab:8443/ https://hello-curl.lab:8443/
package main

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	wiredin "github.com/0xConstant1/wiredin"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "address to listen on")
	out := flag.String("out", "hello.hex", "file to write")
	quic := flag.Bool("quic", false, "capture a QUIC Initial instead")
	serveDir := flag.String("serve", "", "answer every connection and write its hello to this directory")
	caCert := flag.String("ca-cert", "", "with -serve, the CA certificate that signs the server's")
	caKey := flag.String("ca-key", "", "with -serve, the CA's private key")
	flag.Parse()
	if *serveDir != "" {
		ca, err := tls.LoadX509KeyPair(*caCert, *caKey)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.MkdirAll(*serveDir, 0o755); err != nil {
			log.Fatal(err)
		}
		ln, err := net.Listen("tcp", *addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Fatal(serve(ln, ca, *serveDir))
	}
	if *quic {
		pc, err := listenQUIC(*addr)
		if err != nil {
			log.Fatal(err)
		}
		msg, err := captureQUIC(pc)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*out, []byte(hex.EncodeToString(msg)+"\n"), 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%d bytes\n", len(msg))
		return
	}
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
	fmt.Print(summary(raw))
}

func summary(raw []byte) string {
	out := fmt.Sprintf("%d bytes\n", len(raw))
	if ja3, err := wiredin.JA3(raw); err == nil {
		out += "JA3 " + ja3 + "\n"
	}
	if h, err := wiredin.JA3Hash(raw); err == nil {
		out += "JA3 hash " + h + "\n"
	}
	if ja4, err := wiredin.JA4(raw); err == nil {
		out += "JA4 " + ja4 + "\n"
	}
	return out
}

// capture reads handshake records from the first connection on ln until
// they hold a whole message.
func capture(ln net.Listener) ([]byte, error) {
	c, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	fmt.Println("from", c.RemoteAddr())
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return readHello(c)
}

// readHello reads handshake records from c until they hold a whole message.
func readHello(c net.Conn) ([]byte, error) {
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
