//go:build linux || darwin

package projectscan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Git drives discovery and negotiation. Only its two read-only smart HTTP
// operations are relayed to the one URL specified on the command line. This
// gives the parent a byte budget across requests, and keeps the upstream
// credential out of Git, its subprocesses, URLs and temporary storage.
const (
	maxTransfer    int64 = 64 << 20
	maxNegotiation       = 2 << 20
	maxRequests          = 16
)

type credentials struct{ user, token string }

func readCredentials(input io.Reader) (credentials, bool) {
	if input == nil {
		return credentials{}, true
	}
	if f, ok := input.(*os.File); ok {
		st, err := f.Stat()
		if err != nil || st.Mode()&os.ModeCharDevice != 0 {
			return credentials{}, false
		}
	}
	b, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(b) > 8192 {
		return credentials{}, false
	}
	defer clear(b)
	line := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	for _, r := range line {
		if r < 33 || r > 126 {
			return credentials{}, false
		}
	}
	u, t, ok := strings.Cut(line, ":")
	return credentials{u, t}, ok && u != "" && t != ""
}

// Restrict the public Git client to ordinary unicast destinations. These
// exclusions are intentionally conservative, including transition networks.
// A local routing policy can still map public addresses onto private services.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}
var publicV6 = netip.MustParsePrefix("2000::/3")

func publicDestination(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && !publicV6.Contains(ip) {
		return false
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// Check the concrete address selected for each connection, not an earlier
// DNS lookup. TLS still verifies the original hostname. Do not use proxies
// or ambient credentials from the invoking session.
func safeDial(_ string, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil || target.Port() != 443 || !publicDestination(target.Addr()) {
		return errors.New("remote address not permitted")
	}
	return nil
}

type gitHTTP struct {
	url, key string
	auth     credentials
	client   http.RoundTripper
	mu       sync.Mutex
	left     int64
	requests int
	failed   bool
}

func (h *gitHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The per-run capability never appears in a URL or the argument list.
	if r.Header.Get("X-Sch-Session") != h.key || r.URL.IsAbs() {
		http.NotFound(w, r)
		return
	}
	var target, contentType string
	switch {
	case r.Method == "GET" && r.RequestURI == "/repo/info/refs?service=git-upload-pack":
		target = "/info/refs?service=git-upload-pack"
		contentType = "application/x-git-upload-pack-advertisement"
	case r.Method == "POST" && r.RequestURI == "/repo/git-upload-pack" && r.Header.Get("Content-Type") == "application/x-git-upload-pack-request":
		target = "/git-upload-pack"
		contentType = "application/x-git-upload-pack-result"
	default:
		http.NotFound(w, r)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	h.requests++
	// Git compresses large negotiations. Forward the bounded bytes as-is,
	// never expand a request or relay client-selected headers.
	encoding := r.Header.Get("Content-Encoding")
	if h.failed || h.requests > maxRequests || len(r.Header.Values("Content-Encoding")) > 1 ||
		encoding != "" && (r.Method != "POST" || !strings.EqualFold(encoding, "gzip")) {
		h.fail(w)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxNegotiation))
	if err != nil || r.Method == "GET" && len(body) > 0 {
		h.fail(w)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, h.url+target, bytes.NewReader(body))
	if err != nil {
		h.fail(w)
		return
	}
	if r.Method == "POST" {
		req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		if encoding != "" {
			req.Header.Set("Content-Encoding", "gzip")
		}
	}
	if version := r.Header.Get("Git-Protocol"); version == "version=2" || version == "version=1" {
		req.Header.Set("Git-Protocol", version)
	}
	req.Header.Set("Accept", contentType)
	req.Header.Set("User-Agent", "git/sch-scan")
	if h.auth.user != "" {
		req.SetBasicAuth(h.auth.user, h.auth.token)
	}
	// RoundTrip does not follow redirects or forward response headers.
	resp, err := h.client.RoundTrip(req)
	if err != nil {
		h.fail(w)
		return
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || err != nil || media != contentType ||
		resp.Header.Get("Content-Encoding") != "" || resp.ContentLength > h.left {
		h.fail(w)
		return
	}
	w.Header().Set("Content-Type", contentType)
	n, err := io.Copy(w, io.LimitReader(resp.Body, h.left))
	h.left -= n
	if err != nil {
		h.failed = true
		return
	}
	if h.left == 0 {
		if n, err := io.CopyN(io.Discard, resp.Body, 1); n != 0 || err != io.EOF {
			h.failed = true
		}
	}
}

func fetchTips(ctx context.Context, bin, tmp string, opt Options) bool {
	// A stalled credentials pipe must not hold an interrupted scan open.
	if f, ok := opt.RemoteAuth.(*os.File); ok {
		if deadline, ok := ctx.Deadline(); ok {
			if err := f.SetReadDeadline(deadline); err == nil {
				defer f.SetReadDeadline(time.Time{})
				stop := context.AfterFunc(ctx, func() { interruptInput(f) })
				defer stop()
			}
		}
	}
	auth, ok := readCredentials(opt.RemoteAuth)
	if !ok {
		return false
	}
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, Control: safeDial}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second,
		DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()
	return cloneViaHTTP(ctx, bin, tmp, opt.Remote, opt.Branches, auth, transport)
}

func cloneViaHTTP(ctx context.Context, bin, tmp, endpoint string, all bool, auth credentials, rt http.RoundTripper) bool {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	var secret [32]byte
	rand.Read(secret[:])
	h := &gitHTTP{url: endpoint, key: hex.EncodeToString(secret[:]), auth: auth, client: rt, left: maxTransfer}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	go serveLoopback(server, listener, done)
	ok := clone(ctx, bin, tmp, "http://"+listener.Addr().String()+"/repo", h.key, all)
	cancel()
	server.Close()
	<-done
	h.mu.Lock()
	defer h.mu.Unlock()
	return ok && !h.failed && h.requests > 0
}

func interruptInput(f *os.File) { _ = f.SetReadDeadline(time.Now().UTC()) }
func serveLoopback(server *http.Server, listener net.Listener, done chan struct{}) {
	defer close(done)
	_ = server.Serve(listener)
}
func (h *gitHTTP) fail(w http.ResponseWriter) {
	h.failed = true
	w.WriteHeader(http.StatusBadGateway)
}
