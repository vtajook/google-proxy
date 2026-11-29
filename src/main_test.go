package main

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// capture a real ClientHello produced by Go's TLS client
func hello(t *testing.T, name string) []byte {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		c, _ := l.Accept()
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		got <- b[:n]
	}()
	go func() {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			return
		}
		tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
	}()
	return <-got
}

func TestSNI(t *testing.T) {
	for _, n := range []string{"gemini.google.com", "www.youtube.com", "a.b.example.org"} {
		if g := sniOf(hello(t, n)); g != n {
			t.Errorf("sni %q, got %q", n, g)
		}
	}
	if sniOf([]byte("GET / HTTP/1.1\r\n\r\n")) != "" || sniOf(nil) != "" || sniOf([]byte{22, 3, 1, 0, 3, 1, 0, 0, 0}) != "" {
		t.Error("non-TLS / truncated input must give an empty name")
	}
}

func TestMatches(t *testing.T) {
	for h, want := range map[string]bool{"gemini.google.com": true, "GEMINI.google.com.": true, "x.gemini.google.com": true,
		"generativelanguage.googleapis.com": true, "flow.google.com": true, "labs.google": true, "www.labs.google": true, "aisandbox-pa.googleapis.com": true, "www.google.com": true, "waa-pa.clients6.google.com": true, "notgoogle.com": false, "googlevideo.com": false, "rr1---sn-abc.googlevideo.com": false, "youtube.com": false} {
		if matches(h) != want {
			t.Errorf("matches(%q) != %v", h, want)
		}
	}
}
