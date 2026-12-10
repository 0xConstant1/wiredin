// Command hellodump prints, as JSON, the first ClientHello message each named
// preset sends. wiredin-release copies it into a checkout of a release and
// runs it there, so it uses only API every release since v0.5.0 has.
//
//	go run ./cmd/wiredin-release/hellodump chrome-158 firefox-161
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/0xConstant1/wiredin"
)

type hello struct {
	Hello   string `json:"hello"`   // the ClientHello message, in hex
	Shuffle bool   `json:"shuffle"` // the preset shuffles its extensions
}

func main() {
	out := map[string]hello{}
	for _, name := range os.Args[1:] {
		p, err := wiredin.Preset(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, name+":", err)
			continue
		}
		render := tcpHello
		if strings.Contains(name, "quic") {
			render = quicHello
		}
		msg, err := render(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, name+":", err)
			continue
		}
		out[name] = hello{Hello: hex.EncodeToString(msg), Shuffle: p.Spec().ShuffleExtensions}
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func tcpHello(p wiredin.Profile) ([]byte, error) {
	client, server := net.Pipe()
	defer server.Close()
	c, err := wiredin.UClient(client, &tls.Config{ServerName: "example.com"}, p)
	if err != nil {
		client.Close()
		return nil, err
	}
	go func() {
		c.Handshake()
		client.Close()
	}()
	var msg []byte
	for {
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(server, hdr); err != nil {
			return nil, err
		}
		body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
		if _, err := io.ReadFull(server, body); err != nil {
			return nil, err
		}
		msg = append(msg, body...)
		if len(msg) >= 4 {
			if n := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])); len(msg) >= n {
				return msg[:n], nil
			}
		}
	}
}

func quicHello(p wiredin.Profile) ([]byte, error) {
	q, err := wiredin.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: "example.com"}}, p)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	q.SetTransportParameters([]byte{0x01, 0x02, 0x67, 0x10}) // max_idle_timeout 10000
	if err := q.Start(context.Background()); err != nil {
		return nil, err
	}
	for e := q.NextEvent(); e.Kind != tls.QUICNoEvent; e = q.NextEvent() {
		if e.Kind == tls.QUICWriteData {
			return e.Data, nil
		}
	}
	return nil, errors.New("no ClientHello")
}
