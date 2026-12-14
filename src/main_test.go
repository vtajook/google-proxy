package main

import (
	"crypto/tls"
	"io"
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
		"generativelanguage.googleapis.com": true, "flow.google.com": true, "labs.google": true, "www.labs.google": true, "aisandbox-pa.googleapis.com": true, "waa-pa.clients6.google.com": true, "music.youtube.com": true, "open.spotify.com": true, "www.google.com": false, "signaler-pa.clients6.google.com": true, "accounts.google.com": true, "www.gstatic.com": false, "connectivitycheck.gstatic.com": false, "play.googleapis.com": false, "fonts.gstatic.com": true, "spclient.wg.spotify.com": true, "notgoogle.com": false, "googlevideo.com": false, "rr1---sn-abc.googlevideo.com": false, "youtube.com": false} {
		if matches(h) != want {
			t.Errorf("matches(%q) != %v", h, want)
		}
	}
}

// SOCKS5 with an IPv4 target sends ATYP 1 and the 4 address bytes
func TestDialSocksIPv4(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 3)
		io.ReadFull(c, b)
		c.Write([]byte{5, 0})
		r := make([]byte, 10)
		io.ReadFull(c, r)
		if r[3] != 1 || r[4] != 142 || r[5] != 250 || r[6] != 1 || r[7] != 2 || r[8] != 1 || r[9] != 187 {
			c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		c.Write([]byte{5, 0, 0, 1, 1, 2, 3, 4, 0, 80})
		io.Copy(c, c)
	}()
	socksAddr = l.Addr().String()
	defer func() { socksAddr = "" }()
	c, err := dialSocks("142.250.1.2")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// a minimal SOCKS5 server: checks the request names host:443, then echoes
func TestDialSocks(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 3)
		io.ReadFull(c, b)
		c.Write([]byte{5, 0})
		h := make([]byte, 5)
		io.ReadFull(c, h)
		name := make([]byte, int(h[4])+2)
		io.ReadFull(c, name)
		if string(name[:len(name)-2]) != "gemini.google.com" || name[len(name)-2] != 1 || name[len(name)-1] != 187 {
			c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		c.Write([]byte{5, 0, 0, 1, 1, 2, 3, 4, 0, 80})
		io.Copy(c, c)
	}()
	socksAddr = l.Addr().String()
	defer func() { socksAddr = "" }()
	c, err := dialSocks("gemini.google.com")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hi"))
	got := make([]byte, 2)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hi" {
		t.Fatalf("echo: %q %v", got, err)
	}
	if _, ok := c.(*net.TCPConn); !ok {
		t.Fatal("not a TCPConn")
	}
}

func TestFronts(t *testing.T) {
	fronts = nil
	rememberFront("spotify.com", "1.1.1.1")
	rememberFront("www.google.com", "142.251.150.119")
	rememberFront("gemini.google.com", "142.251.150.2")
	rememberFront("gemini.google.com", "142.251.150.2")
	if g := goodFronts(); len(g) != 2 || g[0] != "142.251.150.2" {
		t.Fatalf("fronts %v", g)
	}
}
