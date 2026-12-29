//go:build linux || darwin || windows

package probe

import (
	"os"
	filepath "path"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestYarnBeforePreflightVersion(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr", "/usr/bin", "/home", "/home/u")
	marker := filepath.Join(t.TempDir(), "asked")
	tr.File("/usr/bin/yarn", "#!/bin/sh\necho \"$YARN_IGNORE_PATH $DISABLE_V8_COMPILE_CACHE\" > "+marker+"\necho 4.19.0\n", 0, 0, 0755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	run := func() Result {
		return runWith(r, trust.Root(), "/home/u", "/", 1000, nil, &sysDirs{binDirs: []string{"/usr/bin"}})
	}
	if run().YarnVersion == nil {
		t.Fatal("control version missing")
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "1 1\n" {
		t.Error("control did not disable path selection and the compile cache")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	tr.File("/home/u/.yarnrc.yml", "plugins: [example]\n", 0, 0, 0644)
	if run().YarnVersion != nil {
		t.Error("version should have been withheld")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("Yarn started with an external plugin")
	}
}
