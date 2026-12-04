//go:build linux || darwin

package probe

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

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

// S3C2-5: a tool that exits but leaves something running that holds its
// stdout (a daemon, a background job) no longer holds the run until that
// exits: after toolWaitDelay the pipe is closed, and what the tool printed is
// kept, as it exited 0. On 4ac513c this took the full 30 s (41 s MEASURED with
// a 40 s job in the review). CONTROLs: without WaitDelay the bound fails;
// without taking ErrWaitDelay as the tool's success the version is lost.
func TestRunToolDoesNotWaitForWhatTheToolLeftRunning(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	bin := writeFakeTool(t, dir, "npm", "sleep 30 &\necho $! > "+pidFile+"\necho 11.12.0")
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	start := time.Now()
	out, ok := runTool(bin, buildChildEnv("", []string{"/usr/bin", "/bin"}), "--version")
	took := time.Since(start)
	if took > toolWaitDelay+3*time.Second {
		t.Fatalf("runTool took %v: it waited for the tool's background job", took)
	}
	if !ok || strings.TrimSpace(out) != "11.12.0" {
		t.Fatalf("runTool = %q, %v; want the version the tool printed", out, ok)
	}
}

// S3C2-4: a probed python3 writes no bytecode (pip under HOME got 344 .pyc
// files from one preflight in the review): its environment says so.
func TestChildEnvWritesNoBytecode(t *testing.T) {
	env := buildChildEnv("/home/u", []string{"/usr/bin"})
	n := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, "PYTHONDONTWRITEBYTECODE=") {
			n++
			if kv != "PYTHONDONTWRITEBYTECODE=1" {
				t.Fatalf("%q", kv)
			}
		}
	}
	if n != 1 {
		t.Fatalf("PYTHONDONTWRITEBYTECODE set %d times in %q", n, env)
	}
}
