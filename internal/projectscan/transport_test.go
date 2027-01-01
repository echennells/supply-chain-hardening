//go:build linux || darwin

package projectscan

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthFromExplicitInput(t *testing.T) {
	for _, input := range []string{"", "user", ":empty", "user:", "u:p\nother:secret\n", "u:tab\t", "u:" + strings.Repeat("A", 8192)} {
		if _, ok := readCredentials(context.Background(), strings.NewReader(input)); ok {
			t.Fatal("accepted malformed credentials")
		}
	}
	if a, ok := readCredentials(context.Background(), strings.NewReader("user:dummy:token\r\n")); !ok || a.user != "user" || a.token != "dummy:token" {
		t.Fatal("cannot read credentials")
	}
	if a, ok := readCredentials(context.Background(), nil); !ok || a.user != "" {
		t.Fatal("anonymous request requires no credentials")
	}
}

func TestNetworkScope(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "0.0.0.0", "169.254.169.254", "192.168.0.1", "100.64.0.1", "::1", "fd00::1", "::ffff:10.0.0.1", "168.63.129.16"} {
		if publicDestination(netip.MustParseAddr(s)) {
			t.Fatalf("non-public destination %s", s)
		}
	}
	if safeDial("tcp", "8.8.8.8:443", nil) != nil || safeDial("tcp", "8.8.8.8:80", nil) == nil {
		t.Fatal("unexpected HTTPS port policy")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHTTPLimits(t *testing.T) {
	const discovery = "/repo/info/refs?service=git-upload-pack"
	for _, tc := range []struct {
		name, key, path string
		size            int64
		status, want    int
		blocked         bool
	}{
		{"wrong session", "no", discovery, 1, 200, 404, true},
		{"unrelated path", "ok", "/other", 1, 200, 404, true},
		{"write operation", "ok", "/repo/info/refs?service=git-receive-pack", 1, 200, 404, true},
		{"redirect", "ok", discovery, 1, 302, 502, false},
		{"oversize", "ok", discovery, 50, 200, 502, false},
		{"chunked oversize", "ok", discovery, -1, 200, 200, false},
		{"success", "ok", discovery, 4, 200, 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := gitHTTP{url: "https://git.example.org/test", key: "ok", left: 4}
			h.client = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				if r.URL.String() != "https://git.example.org/test/info/refs?service=git-upload-pack" || r.Header.Get("X-Sch-Session") != "" || r.Header.Get("Authorization") != "" {
					t.Fatal("leaked a header or used the wrong endpoint")
				}
				data := "test"
				if tc.size < 0 {
					data += "overflow"
				}
				return &http.Response{Body: io.NopCloser(strings.NewReader(data)), ContentLength: tc.size, Header: http.Header{"Content-Type": {"application/x-git-upload-pack-advertisement"}}, StatusCode: tc.status}, nil
			})
			r := httptest.NewRequest("GET", tc.path, nil)
			r.Header.Set("X-Sch-Session", tc.key)
			r.Header.Set("Authorization", "ignored")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if called == tc.blocked || w.Code != tc.want || w.Code == 200 && w.Body.Len() > 4 || h.failed != (!tc.blocked && tc.name != "success") {
				t.Fatalf("unexpected response status=%d called=%v failed=%v", w.Code, called, h.failed)
			}
		})
	}
}

// Exercise real Git negotiation on loopback with an authenticated TLS server.
// No live hosting account, access token or external network is needed.
func TestPrivateGitTips(t *testing.T) {
	const bin = "/usr/bin/git"
	if _, err := os.Stat(bin); err != nil {
		t.Skip("system Git unavailable")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "fixture")
	if err := os.Mkdir(repo, 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = repo
		cmd.Env = []string{"HOME=" + root, "PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Git fixture failed: %v %s", err, out)
		}
	}
	git("init", "-q", "--template=", "-b", "main")
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	commit := func() {
		git("add", ".")
		git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
	}
	write("package.json", "{}")
	commit()
	git("switch", "-qc", "old")
	write("package.json", `{"scripts":{"dev":"node init"}}`)
	write("init", "// inert")
	commit()
	git("switch", "-q", "main")
	// Distinct tips force a large negotiation. Many aliases of one
	// commit do not exercise Git's compressed upload-pack requests.
	for i := range 40 {
		git("switch", "-qc", fmt.Sprintf("test-%02d", i), "main")
		write("sample", fmt.Sprint(i))
		commit()
	}
	git("switch", "-q", "main")
	var compressed atomic.Bool
	backend := cgi.Handler{Path: bin, Args: []string{"http-backend"}, Dir: root, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=" + root}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if r.Header.Get("X-Sch-Session") != "" {
			t.Error("local key reached the upstream server")
		}
		if !ok || u != "example" || p != "dummy" {
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Content-Encoding") == "gzip" {
			compressed.Store(true)
		}
		backend.ServeHTTP(w, r)
	}))
	defer server.Close()
	for _, tc := range []struct {
		name string
		auth credentials
		all  bool
		tips int
	}{
		{"anonymous", credentials{}, false, 0},
		{"default", credentials{"example", "dummy"}, false, 1},
		{"all", credentials{"example", "dummy"}, true, 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			ok := cloneViaHTTP(ctx, bin, tmp, server.URL+"/fixture/.git", tc.all, tc.auth, server.Client().Transport)
			if ok != (tc.tips != 0) {
				t.Fatalf("unexpected fetch result %v", ok)
			}
			if !ok {
				return
			}
			dir := filepath.Join(tmp, "objects.git")
			cfg, err := os.ReadFile(filepath.Join(dir, "config"))
			if err != nil || strings.Contains(string(cfg), "dummy") || strings.Contains(string(cfg), server.URL) {
				t.Fatal("unexpected clone config")
			}
			s := scanner{ctx: ctx, left: maxTotal, Report: Report{Complete: true}}
			s.readRefs(gitReader{ctx, bin, dir})
			if !s.Complete || s.Branches != tc.tips || len(s.Findings) != min(1, tc.tips-1) {
				t.Fatalf("unexpected report %+v", s.Report)
			}
			if tc.all && !compressed.Load() {
				t.Log("Git negotiated without compression on this host")
			} else if tc.all {
				t.Log("confirmed compressed negotiation")
			}
			if tc.all && (s.Findings[0].Rule != "npm-init" || s.Findings[0].Ref != "refs/heads/old") {
				t.Fatal("wrong branch for finding")
			}
		})
	}
}

func TestGitOutputBudget(t *testing.T) {
	sink := cappedOutput{limit: 4}
	if _, err := sink.Write([]byte("large")); err == nil || sink.data.Len() != 0 {
		t.Fatal("Git output was not bounded")
	}
}

func TestRequestEncodings(t *testing.T) {
	for _, tc := range []struct {
		method, encoding string
		allow            bool
	}{
		{"POST", "gzip", true}, {"POST", "", true}, {"POST", "br", false}, {"POST", "gzip, gzip", false}, {"GET", "gzip", false},
	} {
		path := "/repo/git-upload-pack"
		if tc.method == "GET" {
			path = "/repo/info/refs?service=git-upload-pack"
		}
		r := httptest.NewRequest(tc.method, path, strings.NewReader("test"))
		r.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		r.Header.Set("X-Sch-Session", "secret")
		if tc.encoding != "" {
			r.Header.Set("Content-Encoding", tc.encoding)
		}
		h := gitHTTP{url: "https://git.example.org/test", key: "secret", left: 32}
		called := false
		h.client = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			called = true
			if req.Header.Get("Content-Encoding") != tc.encoding {
				t.Error("lost encoding")
			}
			return &http.Response{Body: io.NopCloser(strings.NewReader("ok")), StatusCode: 200, Header: http.Header{"Content-Type": {"application/x-git-upload-pack-result; charset=utf-8"}}}, nil
		})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if called != tc.allow || (w.Code == 200) != tc.allow {
			t.Errorf("unexpected encoding result %s %q status %d", tc.method, tc.encoding, w.Code)
		}
	}
}

func FuzzGitRelay(f *testing.F) {
	f.Add("gzip", []byte("negotiation"), uint8(16))
	f.Add("br", []byte("example"), uint8(0))
	f.Fuzz(func(t *testing.T, encoding string, body []byte, limit uint8) {
		if len(encoding) > 128 || len(body) > maxNegotiation+1 {
			t.Skip()
		}
		req := httptest.NewRequest("POST", "/repo/git-upload-pack", bytes.NewReader(body))
		req.Header.Set("X-Sch-Session", "test")
		req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		req.Header.Set("Content-Encoding", encoding)
		h := gitHTTP{url: "https://git.example.org/repo", key: "test", left: int64(limit)}
		h.client = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != "https://git.example.org/repo/git-upload-pack" || r.Header.Get("X-Sch-Session") != "" || len(body) > maxNegotiation || encoding != "" && !strings.EqualFold(encoding, "gzip") {
				t.Fatal("relay boundary failed")
			}
			return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{"Content-Type": {"application/x-git-upload-pack-result"}}}, nil
		})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Body.Len() > int(limit) || h.left < 0 || len(body) > int(limit) && !h.failed {
			t.Fatal("relay exceeded response budget")
		}
	})
}

func TestCredentialInputCancellation(t *testing.T) {
	for _, partial := range []string{"", "user:partial"} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()
		if _, err := w.WriteString(partial); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		finished := make(chan bool, 1)
		go func() { _, ok := readCredentials(ctx, r); finished <- ok }()
		select {
		case ok := <-finished:
			if ok || ctx.Err() == nil {
				t.Fatal("incomplete credential accepted before EOF")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("waiting for credential input after cancellation")
		}
	}
}
