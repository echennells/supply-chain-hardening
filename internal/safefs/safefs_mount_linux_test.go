package safefs

import (
	"os"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// As uid 1000: a file that cannot be renamed over nor opened for writing, as under a
// read-only mount (there EBUSY, then EROFS; mode 0400 gives EACCES).
func TestHelperReadOnlyMount(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	h, err := r.OpenDir("/home/u", trust.User(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	testHookRename = func(bool) error { return unix.EBUSY }
	for range 3 {
		_, err = CreateOrReplace(h, ".npmrc", []byte("new\n"), Options{UID: -1, GID: -1, Mode: 0o600, Prev: sum("old\n"), InPlace: true})
		println("ERR", err != nil)
	}
	es, _ := os.ReadDir(args[0] + "/home/u")
	for _, e := range es {
		println("ENTRY " + e.Name())
	}
}

// Each try left one more copy of the file, with its token.
func TestReadOnlyMountLeavesNoCopy(t *testing.T) {
	tr, _ := setup(t)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/.npmrc", "old\n", u, u, 0o400)
	out, err := testfs.RunAs(t, u, u, "TestHelperReadOnlyMount", tr.Root)
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if strings.Count(out, "ERR true") != 3 || strings.Contains(out, "ENTRY .npmrc.") {
		t.Errorf("%s", out)
	}
}
