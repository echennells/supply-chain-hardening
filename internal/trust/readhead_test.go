//go:build linux || darwin || windows

package trust

import (
	"os"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

func TestReadHeadDistinguishesShortFilesFromIncompleteReads(t *testing.T) {
	dir := t.TempDir()
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	name := dir + "/fixture"
	if err := os.WriteFile(name, []byte("sample"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(unix.FromNative(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	info, _, err := r.Look("/fixture")
	if err != nil {
		t.Fatal(err)
	}
	if b := readHead(int(d.Fd()), "fixture", name, info, 256); string(b) != "sample" {
		t.Errorf("short readable fixture: %q", b)
	}
	if err := os.Truncate(name, 2); err != nil {
		t.Fatal(err)
	}
	if b := readHead(int(d.Fd()), "fixture", name, info, 256); b != nil {
		t.Error("accepted an incomplete read")
	}
}
