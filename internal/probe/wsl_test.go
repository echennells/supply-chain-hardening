//go:build linux || darwin

package probe

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// WSL 2, and what Node and npm install in Windows, without what does not
// matter here.
const (
	mountedDrive = `373 292 0:111 / /mnt/c rw,noatime - 9p C:\134 rw,aname=drvfs;path=C:\;uid=1000;gid=1000;metadata;umask=22;fmask=11;symlinkroot=/mnt/,cache=0x5,access=client,msize=65536,trans=fd,rfd=6,wfd=6
`
	npmOfWindows = `#!/usr/bin/env bash

# This is used by the Node.js installer, which expects the cygwin/mingw
basedir=$(dirname "$(echo "$0" | sed -e 's,\\,/,g')")
NODE_EXE="$basedir/node.exe"
if ! [ -x "$NODE_EXE" ]; then
  NODE_EXE="$basedir/node"
fi
"$NODE_EXE" "$basedir/node_modules/npm/bin/npm-cli.js" "$@"
`
	shimOfWindows = `#!/bin/sh
basedir=$(dirname "$(echo "$0" | sed -e 's,\\,/,g')")

if [ -x "$basedir/node" ]; then
  exec "$basedir/node"  "$basedir/node_modules/pnpm/bin/pnpm.mjs" "$@"
else
  exec node  "$basedir/node_modules/pnpm/bin/pnpm.mjs" "$@"
fi
`
	pnpm12OfWindows = `#!/bin/sh
basedir=$(dirname "$(echo "$0" | sed -e 's,\\,/,g')")

exec "$basedir/node_modules/pnpm/pnpm.exe"   "$@"
`
)

func TestProgramsOfWindows(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("WSL is Linux")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "started")
	for p, body := range map[string]string{
		"bin/deno":            "#!/bin/sh\n# not deno.exe\necho 'deno 2.9.0'\n",
		"bin/npm":             npmOfWindows, // npm has this script in Linux too
		"mnt/c/nodejs/npm":    npmOfWindows,
		"mnt/c/npm/pnpm":      shimOfWindows,
		"mnt/c/npm12/pnpm":    pnpm12OfWindows,
		"mnt/c/npm/deno":      "#!/bin/sh\n  # not deno.exe\nexec node \"$basedir/deno.js\"\n",
		"mnt/c/npm/bun":       "#!/bin/sh\nexec \"$basedir/node_modules/bun/bin/bun.exe\"   \"$@\"\n",
		"mnt/c/tools/python3": "MZ\x90\x00",
		"mnt/c/plant/yarn":    "#!/bin/sh\ntouch " + marker + "\necho 4.19.0\n",
	} {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, wsl := range []bool{false, true} {
		if wsl {
			if err := os.MkdirAll(filepath.Join(root, "proc/self"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "proc/self/mountinfo"), []byte(mountedDrive), 0o444); err != nil {
				t.Fatal(err)
			}
		}
		r, err := trust.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		for p, want := range map[string]bool{
			"/bin/deno": false, "/bin/npm": false, "/mnt/c/npm/pnpm": false, "/mnt/c/npm/deno": false, "/mnt/c/plant/yarn": false, "/bin/none": false,
			"/mnt/c/nodejs/npm": wsl, "/mnt/c/npm12/pnpm": wsl, "/mnt/c/npm/bun": wsl, "/mnt/c/tools/python3": wsl,
		} {
			f, _ := r.Peek(p, HeadOfScript)
			if got := CopyOfWindows(r, f); got != want {
				t.Errorf("WSL %v: %s: %v, want %v", wsl, p, got, want)
			}
		}
		path := "/mnt/c/nodejs:/bin:/mnt/c/npm:/mnt/c/tools:/mnt/c/plant"
		notes := copiesOfWindows(r, path)
		if !wsl {
			if len(notes) != 0 {
				t.Errorf("no WSL: %q", notes)
			}
			continue
		}
		if all := strings.Join(notes, "\n"); len(notes) != 3 || !strings.Contains(all, "npm here is the one of Windows, /mnt/c/nodejs/npm.") || !strings.Contains(all, "bun here") || !strings.Contains(all, "python3 here") {
			t.Errorf("notes %q", notes)
		}
		if said := strings.Join(SkippedProtections(render.Settings{}, Result{Probed: true, OfWindows: notes}), "\n"); !strings.Contains(said, strings.Join(notes, "\n")) {
			t.Errorf("not among the notes of apply: %q", said)
		}
		uid := os.Geteuid()
		if uid == 0 {
			uid = testfs.UID
		}
		sys := &sysDirs{etcXDG: "/no-etc-xdg", binDirs: []string{"/bin"}, npmBins: []string{"/bin/npm"}, pnpmDirs: []string{"/bin"}, nPrefixRoot: "/no-n"}
		res := runWith(r, trust.User(uid), "/home/u", "/", uid, map[string]string{"PATH": path}, sys)
		if _, err := os.Stat(marker); err == nil || res.YarnVersion != nil {
			t.Error("a program on a drive of Windows was started")
		}
	}
}
