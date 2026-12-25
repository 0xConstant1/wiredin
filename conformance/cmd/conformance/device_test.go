package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xConstant1/wiredin/conformance/transcript"
)

func TestDevice(t *testing.T) {
	lab := newLab(t, dotnetRefs)
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	n := 0
	add := func(doorPort string, probePort int, path string, after time.Duration, idle float64) {
		c := transcript.HTTPConn{
			Port: probePort, Offered: []string{"http/1.1"}, Accepted: t0.Add(after),
			Requests: []transcript.H1Request{{Head: "GET " + path + " HTTP/1.1\r\nHost: 192.0.2.7:" + doorPort +
				"\r\nAccept-Language: xx\r\nReferer: https://192.0.2.7:" + doorPort + "/lab/device\r\n\r\n"}},
			Close: transcript.HTTPClose{How: "fin", Idle: idle},
			Page:  path == "/lab/device",
		}
		n++
		writeJSON(t, filepath.Join(lab, "results", "device", "phone", string(rune('a'+n))+".json"), c)
	}
	add("9477", 8477, "/lab/device", 0, 0)
	add("9477", 8477, "/main", time.Second, 29_000)
	add("9500", 8470, "/lengths", 2*time.Second, 0)
	add("9501", 8470, "/cookies", 3*time.Second, 0)
	add("9504", 8477, "/lab/tap/0", 0, 0)
	add("9478", 8478, "/idle", 4*time.Second, 240_000)
	add("9506", 8477, "/lab/results", 5*time.Second, 0)

	var out bytes.Buffer
	if code := run([]string{"device", "-lab", lab, "phone", "safari"}, &out); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	if want := "7 records: 4 transcripts, 2 connections outside the runs\n"; out.String() != want {
		t.Errorf("output %q, want %q", out.String(), want)
	}
	tests := []struct {
		path  string
		first []string
		idle  float64
	}{
		{path: "safari/http/8477.json", first: []string{"/main"}},
		{path: "safari-more/http/8470.json", first: []string{"/cookies", "/lengths"}},
		{path: "safari-nav/http/8477.json", first: []string{"/lab/tap/0"}},
		{path: "safari-idle/http/8478.json", first: []string{"/idle"}, idle: 240_000},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			var got transcript.HTTPTranscript
			if err := readJSON(filepath.Join(lab, "results", "transcripts", filepath.FromSlash(tt.path)), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Conns) != len(tt.first) {
				t.Fatalf("%d connections, want %d", len(got.Conns), len(tt.first))
			}
			host := "http-" + got.Client + ".lab"
			for i, c := range got.Conns {
				head := c.Requests[0].Head
				if !strings.HasPrefix(head, "GET "+tt.first[i]+" ") || c.SNI != host || c.Close.Idle != tt.idle {
					t.Errorf("connection %d: %q from %s, idle %v", i, head, c.SNI, c.Close.Idle)
				}
				if strings.Contains(head, "192.0.2.7") || !strings.Contains(head, "Host: "+host+":") ||
					!strings.Contains(head, "/lab/page\r\n") || !strings.Contains(head, "Accept-Language: "+_labLanguage+"\r\n") {
					t.Errorf("connection %d keeps the device's own values: %q", i, head)
				}
			}
		})
	}
}
