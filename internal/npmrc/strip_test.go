package npmrc

import (
	"bytes"
	"strings"
	"testing"
)

func TestStripBlockRoundTripAndTamper(t *testing.T) {
	settings := []byte("; Managed by supply-chain-hardening\nignore-scripts=true\nmin-release-age=2\n")
	for _, tc := range []struct {
		name     string
		existing []byte
		exists   bool
		onlyBlk  bool
	}{
		{"absent", nil, false, false},
		{"plain", []byte("registry=https://registry.corp.example/\n//registry.corp.example/:_authToken=tok\n"), true, true},
		{"no-trailing-nl", []byte("registry=https://registry.corp.example/"), true, true},
		{"crlf", []byte("registry=https://registry.corp.example/\r\nproxy=http://p:8080\r\n"), true, true},
		{"bare-cr", []byte("a=1\rb=2"), true, true},
		{"utf8-bom", []byte("\xef\xbb\xbfregistry=https://registry.corp.example/\n"), true, true},
		{"empty-existing", []byte(""), true, true},
		{"removed-conflict", []byte("ignore-scripts=false\nregistry=https://corp/\n"), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := MergeWithOptions(tc.existing, tc.exists, settings, Options{RemoveBefore: true})
			if err != nil {
				t.Fatalf("MergeWithOptions: %v", err)
			}
			if tc.exists {
				if got := AddedOnlyBlock(tc.existing, res.Content, res.BlockLen); got != tc.onlyBlk {
					t.Fatalf("AddedOnlyBlock = %v; want %v", got, tc.onlyBlk)
				}
			}
			stripped, ok, err := StripBlock(res.Content)
			if err != nil || !ok {
				t.Fatalf("StripBlock: ok=%v err=%v", ok, err)
			}
			if tc.onlyBlk && !bytes.Equal(stripped, tc.existing) {
				t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", stripped, tc.existing)
			}
			if !tc.exists && len(stripped) != 0 {
				t.Fatalf("absent round-trip left %q", stripped)
			}
			// Tampered block checksum must return ok=false.
			tampered := bytes.Replace(res.Content, []byte("ignore-scripts=true"), []byte("ignore-scripts=false"), 1)
			if _, ok2, err2 := StripBlock(tampered); err2 != nil || ok2 {
				t.Fatalf("tampered block: ok=%v err=%v; want false, nil", ok2, err2)
			}
		})
	}

	// Plain file with no block returns ok=false.
	if _, ok, err := StripBlock([]byte("registry=https://example/\n")); err != nil || ok {
		t.Fatalf("no block: ok=%v err=%v", ok, err)
	}
	// NUL byte is refused.
	if _, _, err := StripBlock([]byte("a=1\x00\n")); err == nil {
		t.Fatal("expected NUL error")
	}
	// Doubled block text fails closed.
	res, err := Merge(nil, false, settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := StripBlock([]byte(strings.Repeat(string(res.Content), 2))); ok {
		t.Fatal("doubled block should not strip")
	}
}
