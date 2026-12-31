//go:build linux || darwin

package projectscan

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNonPublicNetworks(t *testing.T) {
	if !publicDestination(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("public IPv6 refused")
	}
	for _, ip := range []string{"0.0.0.1", "192.0.2.1", "198.18.0.1", "240.0.0.1", "2001:db8::1", "64:ff9b::1", "64:ff9b:1::1", "2002::1", "2001:2::1", "100::1", "::ffff:0:10.0.0.1"} {
		if publicDestination(netip.MustParseAddr(ip)) {
			t.Errorf("allowed special-use %s", ip)
		}
	}
	for _, host := range []string{"127.1", "localhost.", "example.org.", "0x7f.0.0.1", "a..b", "-git.example", "git.internal", "a.local"} {
		if remoteURL("https://" + host + "/a") {
			t.Errorf("allowed invalid host %s", host)
		}
	}
}
func TestNoLinkedRootOrSettings(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("local traversal is tested on the unprivileged pass")
	}
	d := t.TempDir()
	dest := t.TempDir()
	for _, p := range []string{"root", ".VSCODE", "scripts"} {
		if err := os.Symlink(dest, filepath.Join(d, p)); err != nil {
			t.Fatal(err)
		}
	}
	if r := Inspect(filepath.Join(d, "root")+"/", Options{}); r.Complete {
		t.Error("followed linked root")
	}
	if r := Inspect(d, Options{Extended: true}); r.Complete || len(r.Findings) != 2 {
		t.Errorf("missing linked settings warnings %+v", r)
	}
}

func TestBatchBoundaries(t *testing.T) {
	const records = "id blob 6\nabcdef\nother blob 0\n\n"
	for stride := 1; stride <= len(records); stride++ {
		seen := 0
		w := batchWriter{files: []blob{{"one", "id", 6, 3}, {"two", "other", 0, 0}}, consume: func(name string, b []byte) {
			if (name == "one" && string(b) != "abc") || (name == "two" && len(b) != 0) {
				t.Error("bad prefix")
			}
			seen++
		}}
		for i := 0; i < len(records); i += stride {
			p := []byte(records[i:min(i+stride, len(records))])
			if n, err := w.Write(p); err != nil || n != len(p) {
				t.Fatal(n, err)
			}
		}
		if w.done != 2 || seen != 2 {
			t.Fatal("dropped records")
		}
		if _, err := w.Write([]byte("extra")); err == nil {
			t.Fatal("accepted extra Git data")
		}
	}
}
func FuzzRemoteInputs(f *testing.F) {
	f.Add("https://git.example.org/a/b", []byte("oid blob 3\nabc\n"))
	f.Add("https://example.org:443/name", []byte("user:dummy"))
	f.Fuzz(func(t *testing.T, endpoint string, raw []byte) {
		if len(raw) > maxFile || len(endpoint) > 8192 {
			t.Skip()
		}
		if remoteURL(endpoint) && !strings.HasPrefix(endpoint, "https://") {
			t.Error("accepted non-HTTPS URL")
		}
		if _, ok := readCredentials(context.Background(), bytes.NewReader(raw)); ok && len(raw) > 8192 {
			t.Error("accepted oversized input")
		}
		if ip, err := netip.ParseAddr(endpoint); err == nil {
			publicDestination(ip)
		}
		w := batchWriter{files: []blob{{"sample", "oid", 3, 2}}, consume: func(_ string, b []byte) {
			if len(b) != 2 {
				t.Fatal("prefix length")
			}
		}}
		_, _ = w.Write(raw)
		if w.done > 0 && (len(raw) != 0 && !bytes.HasPrefix(raw, []byte("oid blob 3\n"))) {
			t.Fatal("unexpected record")
		}
	})
}
