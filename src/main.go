// gemini-v6: a tiny transparent TLS proxy. Connections that nft REDIRECTed here are looked at by their SNI:
// Gemini host names are dialed over IPv6, everything else is relayed untouched to the original IPv4
// destination. Nothing is decrypted. If IPv6 fails, Gemini falls back to the original IPv4 destination.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// srcV6: the IPv6 address Google-bound connections leave from (empty = the server's default)
var srcV6 = net.ParseIP(os.Getenv("GV6_SRC"))

// socksAddr: when set (Cloudflare WARP in proxy mode, e.g. 127.0.0.1:40000), Google names go out through
// this SOCKS5 proxy instead of IPv6. Used when Google blocks both the IPv4 and the IPv6 of the server.
var socksAddr = os.Getenv("GV6_SOCKS")

// warpV6: WARP leaves over its IPv6 (names are handed to WARP) instead of IPv4
var warpV6 = os.Getenv("GV6_WARP_V6") == "1"

// every connection the proxy itself opens carries this mark, so the nft rules for traffic that starts on this
// server (v2ray, SSH users) never redirect the proxy's own connections back into the proxy
func markSocket(network, address string, c syscall.RawConn) error {
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 0x6767)
	}); err != nil {
		return err
	}
	return serr
}

// Gemini's page and chat talk to many hosts under google.com / googleapis.com (push, attestation, account,
// logging); when some of them leave from a blocked address Gemini shows "offline" or "something went wrong", so
// the whole of these names goes through IPv6/WARP. Heavy or test traffic that never needs it stays direct (below).
var domains = []string{
	"gemini.google.com", "bard.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "ai.google.dev",
	"flow.google.com", "labs.google", "aisandbox-pa.googleapis.com",
	"music.youtube.com", "youtubei.googleapis.com",
	"spotify.com", "spotifycdn.com",
	"google.com", "googleapis.com", "googleusercontent.com", "gstatic.com"}

// always direct: ping/connectivity tests of VPN apps and Android, and Play Store downloads.
// NOT www.google.com: Gemini's sign-in and "unusual traffic" checks run there, and when it leaves from another
// address than gemini.google.com Google shows the /sorry page ("IP: A != B").
var direct = []string{
	"www.gstatic.com", "connectivitycheck.gstatic.com", "clients1.google.com", "clients3.google.com",
	"play.googleapis.com", "dl.google.com", "android.clients.google.com"}

func under(host string, list []string) bool {
	for _, d := range list {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func matches(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return !under(host, direct) && under(host, domains)
}

// sniOf returns the server_name of a TLS ClientHello record (header included), or "".
func sniOf(rec []byte) string {
	if len(rec) < 9 || rec[0] != 22 || rec[5] != 1 {
		return ""
	}
	p := 9 + 2 + 32 // record hdr(5) + handshake hdr(4) + version(2) + random(32)
	if len(rec) < p+1 {
		return ""
	}
	p += 1 + int(rec[p]) // session id
	if len(rec) < p+2 {
		return ""
	}
	p += 2 + (int(rec[p])<<8 | int(rec[p+1])) // cipher suites
	if len(rec) < p+1 {
		return ""
	}
	p += 1 + int(rec[p]) // compression
	if len(rec) < p+2 {
		return ""
	}
	end := p + 2 + (int(rec[p])<<8 | int(rec[p+1]))
	p += 2
	if end > len(rec) {
		end = len(rec)
	}
	for p+4 <= end {
		typ := int(rec[p])<<8 | int(rec[p+1])
		l := int(rec[p+2])<<8 | int(rec[p+3])
		p += 4
		if p+l > end {
			return ""
		}
		if typ == 0 && l >= 5 { // server_name: list len(2) type(1) name len(2) name
			q := p + 2
			if rec[q] == 0 {
				n := int(rec[q+1])<<8 | int(rec[q+2])
				if q+3+n <= p+l {
					return string(rec[q+3 : q+3+n])
				}
			}
			return ""
		}
		p += l
	}
	return ""
}

func origDst(c *net.TCPConn) (string, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return "", err
	}
	var addr string
	var serr error
	if err := rc.Control(func(fd uintptr) {
		m, e := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, 80) // SO_ORIGINAL_DST
		if e != nil {
			serr = e
			return
		}
		b := m.Multiaddr
		addr = fmt.Sprintf("%d.%d.%d.%d:%d", b[4], b[5], b[6], b[7], int(b[2])<<8|int(b[3]))
	}); err != nil {
		return "", err
	}
	return addr, serr
}

func dial6(host string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var last error = errors.New("no AAAA record")
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			continue
		}
		d := net.Dialer{Timeout: 5 * time.Second, Control: markSocket}
		if srcV6 != nil {
			d.LocalAddr = &net.TCPAddr{IP: srcV6}
		}
		c, e := d.Dial("tcp6", net.JoinHostPort(ip.IP.String(), "443"))
		if e == nil {
			return c, nil
		}
		last = e
	}
	return nil, last
}

// dialWarp4 reaches host over WARP's IPv4: first the address the client was going to, then the host's other IPv4
// addresses; every address gets a second try, since WARP now and then drops a single connect.
func dialWarp4(host, dst string) (net.Conn, error) {
	first, _, _ := net.SplitHostPort(dst)
	cands := []string{first}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil {
		for _, ip := range ips {
			if s := ip.String(); s != first && len(cands) < 4 {
				cands = append(cands, s)
			}
		}
	}
	cancel()
	var last error = errors.New("no IPv4 address")
	for _, ip := range cands {
		for try := 0; try < 2; try++ {
			c, err := dialSocks(ip)
			if err == nil {
				rememberFront(host, ip)
				return c, nil
			}
			last = fmt.Errorf("%s: %v", ip, err)
		}
	}
	// Google's front ends answer every Google name on every address, and WARP cannot reach some address blocks at
	// all: try front-end addresses that already worked through WARP.
	if isGoogleFront(host) {
		for _, ip := range goodFronts() {
			if c, err := dialSocks(ip); err == nil {
				return c, nil
			}
		}
	}
	return nil, last
}

var (
	frontMu sync.Mutex
	fronts  []string // IPv4 front-end addresses that worked through WARP, newest first
)

func isGoogleFront(host string) bool {
	return under(strings.ToLower(host), []string{"google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "labs.google", "ai.google.dev"})
}

func rememberFront(host, ip string) {
	if !isGoogleFront(host) {
		return
	}
	frontMu.Lock()
	defer frontMu.Unlock()
	for _, f := range fronts {
		if f == ip {
			return
		}
	}
	fronts = append([]string{ip}, fronts...)
	if len(fronts) > 8 {
		fronts = fronts[:8]
	}
}

func goodFronts() []string {
	frontMu.Lock()
	defer frontMu.Unlock()
	n := len(fronts)
	if n > 3 {
		n = 3
	}
	return append([]string{}, fronts[:n]...)
}

// dialSocks opens host:443 through the SOCKS5 proxy at socksAddr. An IPv4 address is passed as such, so WARP
// leaves over IPv4: when given a name, WARP resolves it itself and usually leaves over IPv6, and Google places many
// WARP IPv6 addresses in countries where Gemini is "not supported".
func dialSocks(host string) (net.Conn, error) {
	if len(host) > 255 {
		return nil, errors.New("name too long")
	}
	d := net.Dialer{Timeout: 5 * time.Second, Control: markSocket}
	c, err := d.Dial("tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return fail(err)
	}
	if b[0] != 5 || b[1] != 0 {
		return fail(errors.New("socks: no-auth refused"))
	}
	var req []byte
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = append([]byte{5, 1, 0, 1}, ip...)
	} else {
		req = append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	}
	req = append(req, 1, 187) // port 443
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, b); err != nil {
		return fail(err)
	}
	if b[1] != 0 {
		return fail(fmt.Errorf("socks: connect failed (code %d)", b[1]))
	}
	skip := 0
	switch b[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return fail(err)
		}
		skip = int(l[0]) + 2
	default:
		return fail(errors.New("socks: bad reply"))
	}
	if _, err := io.ReadFull(c, make([]byte, skip)); err != nil {
		return fail(err)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// pipe relays both ways. Once one side has finished, the other gets at most 30s more, so half-closed or dead
// connections never pile up (with thousands of users they would exhaust the open-file limit).
func pipe(a, b *net.TCPConn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); a.CloseWrite(); done <- struct{}{} }()
	go func() { io.Copy(b, a); b.CloseWrite(); done <- struct{}{} }()
	<-done
	t := time.Now().Add(30 * time.Second)
	a.SetDeadline(t)
	b.SetDeadline(t)
	<-done
}

func handle(c *net.TCPConn) {
	defer c.Close()
	dst, err := origDst(c)
	if err != nil {
		return
	}
	c.SetReadDeadline(time.Now().Add(8 * time.Second))
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if hdr[0] != 22 || n < 4 || n > 16384 {
		n = 0
	}
	rec := append([]byte{}, hdr...)
	if n > 0 {
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		rec = append(rec, body...)
	}
	c.SetReadDeadline(time.Time{})
	host := sniOf(rec)

	var up net.Conn
	via := "v4"
	if host != "" && matches(host) {
		if socksAddr != "" && warpV6 {
			// WARP IPv6 route: give WARP the name, it leaves over its IPv6; IPv4 only if that fails
			if u, e := dialSocks(host); e == nil {
				up, via = u, "warp"
			} else if u, e2 := dialWarp4(host, dst); e2 == nil {
				up, via = u, "warp(v4)"
				log.Printf("gemini %s: warp ipv6 failed (%v)", host, e)
			} else {
				log.Printf("gemini %s: warp failed (%v; %v), using the original destination", host, e, e2)
			}
		} else if socksAddr != "" {
			// first over IPv4 (the address the client itself was going to); if WARP cannot reach that, let WARP
			// resolve the name and pick the route itself; only if both fail, the original destination
			if u, e := dialWarp4(host, dst); e == nil {
				up, via = u, "warp"
			} else if u, e2 := dialSocks(host); e2 == nil {
				up, via = u, "warp(name)"
				log.Printf("gemini %s: warp ipv4 failed (%v)", host, e)
			} else {
				log.Printf("gemini %s: warp failed (%v; %v), using the original destination", host, e, e2)
			}
		} else if u, e := dial6(host); e == nil {
			up, via = u, "v6"
		} else {
			log.Printf("gemini %s: ipv6 failed (%v), using the original destination", host, e)
		}
	}
	if up == nil {
		u, e := (&net.Dialer{Timeout: 8 * time.Second, Control: markSocket}).Dial("tcp", dst)
		if e != nil {
			return
		}
		up = u
	}
	defer up.Close()
	if host != "" && matches(host) {
		log.Printf("gemini %s via %s", host, via)
	}
	if _, err := up.Write(rec); err != nil {
		return
	}
	ut, ok := up.(*net.TCPConn)
	if !ok {
		return
	}
	c.SetKeepAlive(true)
	ut.SetKeepAlive(true)
	pipe(c, ut)
}

// old Go releases (Ubuntu 22.04 ships 1.18) keep the soft open-file limit at 1024; take the hard limit
func raiseFileLimit() {
	var r syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r) == nil && r.Cur < r.Max {
		r.Cur = r.Max
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &r)
	}
}

// probe: "gemini-v6 probe 4|6 URL" fetches URL straight from this server over IPv4 or IPv6, past the proxy's own
// redirect rules (its sockets carry the proxy mark), and prints "CODE REDIRECT-TARGET [UNSUPPORTED]".
func probe(fam, url string) {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: markSocket}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp"+fam, addr)
	}, TLSHandshakeTimeout: 10 * time.Second}
	cl := &http.Client{Transport: tr, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0 Mobile Safari/537.36")
	resp, err := cl.Do(req)
	if err != nil {
		fmt.Println("000 -")
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	loc := resp.Header.Get("Location")
	if loc == "" {
		loc = "-"
	}
	flag := ""
	if strings.Contains(strings.ToLower(string(body)), "supported in your country") {
		flag = " UNSUPPORTED"
	}
	fmt.Printf("%d %s%s\n", resp.StatusCode, loc, flag)
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "probe" {
		probe(os.Args[2], os.Args[3])
		return
	}
	addr := os.Getenv("GV6_LISTEN")
	if addr == "" {
		addr = "0.0.0.0:8443"
	}
	if v := os.Getenv("GV6_DOMAINS"); v != "" {
		domains = strings.Split(v, ",")
	}
	// extra names that always go direct on this server (e.g. the ping-test host of a VPN app)
	if v := os.Getenv("GV6_DIRECT"); v != "" {
		direct = append(direct, strings.Split(v, ",")...)
	}
	raiseFileLimit()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("gemini-v6 listening on %s for %v", addr, domains)
	for {
		c, err := l.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go handle(c.(*net.TCPConn))
	}
}
