// Command httpprobe terminates TLS under the lab CA on ports 8470 to 8482
// and records every HTTP/1 and HTTP/2 connection, one JSON file each
// (transcript.HTTPConn). Each port behaves as the conformance README
// lists under HTTP probes.
//
//	httpprobe -out results/http -ca-cert certs/ca.pem -ca-key certs/ca.key
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "httpprobe:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("httpprobe", flag.ContinueOnError)
	out := fs.String("out", "out", "directory for the connection records")
	caCert := fs.String("ca-cert", "", "the CA certificate that signs the probe's")
	caKey := fs.String("ca-key", "", "the CA's private key")
	host := fs.String("host", "", "address to listen on")
	connCap := fs.Duration("cap", 10*time.Minute, "longest a connection may stay open")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ca, err := tls.LoadX509KeyPair(*caCert, *caKey)
	if err != nil {
		return fmt.Errorf("load CA: %w", err)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	s, err := newServer(ca, *out, *connCap, stdout)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ports := make([]int, 0, len(_probes))
	for p := range _probes {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	lns := make([]net.Listener, 0, len(ports))
	// No keep-alive probes of the probe's own, so the pcap's are the client's.
	lc := net.ListenConfig{KeepAlive: -1}
	for _, p := range ports {
		ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(*host, fmt.Sprint(p)))
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			return err
		}
		lns = append(lns, ln)
	}
	fmt.Fprintf(stdout, "listening on %d to %d, writing to %s\n", ports[0], ports[len(ports)-1], *out)

	// The first port to fail stops the rest.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for i, ln := range lns {
		wg.Go(func() {
			if err := s.serve(ctx, ln, ports[i]); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
				cancel()
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}
