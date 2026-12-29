//go:build linux || darwin || windows

package probe

import (
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestPnpmPreflightDisablesHooks(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr", "/usr/bin", "/home", "/home/u")
	tr.File("/usr/bin/pnpm", "#!/bin/sh\n[ \"$npm_config_ignore_pnpmfile\" = true ] && [ \"$pnpm_config_ignore_pnpmfile\" = true ] && echo 11.29.1\n", 0, 0, 0755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := runWith(r, trust.Root(), "/home/u", "/", 1000, nil, &sysDirs{pnpmDirs: []string{"/usr/bin"}})
	if got.PnpmVersion == nil || got.PnpmVersion.String() != "11.29.1" {
		t.Fatal("version probe did not disable both hook readers")
	}
}
