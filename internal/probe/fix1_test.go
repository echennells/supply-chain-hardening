//go:build linux || darwin

package probe

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// S3C2-3(a) (rule 1.1): a probed tool that is itself trusted but starts
// through `#!/usr/bin/env <interpreter>` (composer's `env php`, an nvm or
// NodeSource npm's `env node`) finds that interpreter on the PATH it is run
// with. The interpreter here is only in a directory of the user's own that
// the user's PATH lists after a directory another account owns, or one
// everyone can write; neither may be on the probed tools' PATH, or that
// account's php or node runs as the user. The tools still run, with the
// user's own interpreter (the CONTROL that the test reaches the shebang):
// composer and npm say their versions. On a tree without filterTrustedDirs
// the hostile interpreter runs and the marker appears.
func TestProbeChildPathKeepsHostileInterpreterOut(t *testing.T) {
	for _, c := range []struct{ name, hostile string }{
		{"another account's directory", "/home/mallory/bin"},
		{"a world-writable directory", "/usr/local/world"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/usr", "/usr/bin", "/usr/local", "/home")
			tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
			tr.Dir("/home/u/.local", testfs.UID, testfs.UserGID, 0o755)
			tr.Dir("/home/u/.local/bin", testfs.UID, testfs.UserGID, 0o755)
			tr.Dir("/home/u/interp", testfs.UID, testfs.UserGID, 0o755)
			tr.Dir("/home/mallory", testfs.Nobody, testfs.OtherGID, 0o755)
			tr.Dir("/home/mallory/bin", testfs.Nobody, testfs.OtherGID, 0o755)
			tr.Dir("/usr/local/world", 0, 0, 0o777)

			marker := filepath.Join(t.TempDir(), "hostile-interpreter-ran")
			hostile := "#!/bin/sh\necho \"$0 $*\" >> " + marker + "\necho 99.0.0\n"
			for _, name := range []string{"php", "node"} {
				tr.File("/home/mallory/bin/"+name, hostile, testfs.Nobody, testfs.OtherGID, 0o755)
				tr.File("/usr/local/world/"+name, hostile, 0, 0, 0o755)
			}
			// The user's own interpreters: $1 is the script, then its arguments.
			tr.File("/home/u/interp/php", "#!/bin/sh\necho 'Composer version 2.8.1 2025-01-01 00:00:00'\n", testfs.UID, testfs.UserGID, 0o755)
			tr.File("/home/u/interp/node", "#!/bin/sh\nif [ \"$2\" = --version ]; then echo 11.12.0; else echo /etc/npmrc; fi\n", testfs.UID, testfs.UserGID, 0o755)
			// The trusted tools: the user's composer and root's npm.
			tr.File("/home/u/.local/bin/composer", "#!/usr/bin/env php\n<?php\n", testfs.UID, testfs.UserGID, 0o755)
			tr.File("/usr/bin/npm", "#!/usr/bin/env node\n", 0, 0, 0o755)

			res, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Close()
			env := map[string]string{"PATH": c.hostile + ":/home/u/interp:/usr/bin"}
			sys := &sysDirs{
				etcXDG:      "/etc/xdg",
				binDirs:     []string{"/usr/bin"},
				npmBins:     []string{"/usr/bin/npm"},
				pnpmDirs:    []string{"/usr/bin"},
				nPrefixRoot: "/usr/local",
			}
			got := runWith(res, trust.User(testfs.UID), "/home/u", testfs.UID, env, sys)
			if b, err := os.ReadFile(marker); err == nil {
				t.Fatalf("an interpreter in %s ran as the user:\n%s", c.hostile, b)
			}
			if got.ComposerVersion == nil || got.ComposerVersion.String() != "2.8.1" {
				t.Errorf("CONTROL: composer through the user's own php = %v; want 2.8.1", got.ComposerVersion)
			}
			if got.NpmVersion == nil || got.NpmVersion.String() != "11.12.0" {
				t.Errorf("CONTROL: npm through the user's own node = %v; want 11.12.0", got.NpmVersion)
			}
		})
	}
}
