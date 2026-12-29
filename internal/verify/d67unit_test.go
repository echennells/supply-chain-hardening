//go:build linux || darwin || windows

package verify

import (
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 67: shellFile, which finds the shell's copy of a tool whoever
// could write it, finds nothing on root's side; as the user it finds the
// file and reads its head.
func TestD67_ShellFileNotForRoot(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr", "/home/u")
	d67Shared(tr)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, isRoot := range []bool{true, false} {
		c := &runCtx{isRoot: isRoot, opts: Options{Resolver: r}}
		f, ok := c.shellFile(fixtureProgram("/opt/homebrew/bin/npm"), 64)
		if want := !isRoot; ok != want || want && (!f.Exec || string(f.Head) != "#!/usr/bin/env node\n") {
			t.Errorf("shellFile as root=%v: %+v %v", isRoot, f, ok)
		}
	}
}
