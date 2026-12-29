//go:build linux || darwin || windows

package probe

import (
	"os"
	filepath "path"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// S3C2-3(a) (rule 1.1): a probed tool that is itself trusted but starts
// through `#!/usr/bin/env <interpreter>` (bundle's `env ruby`, an nvm or
// NodeSource npm's `env node`) finds that interpreter on the PATH it is run
// with. The interpreter here is only in a directory of the user's own that
// the user's PATH lists after a directory another account owns, or one
// everyone can write; neither may be on the probed tools' PATH, or that
// account's ruby or node runs as the user. The tools still run, with the
// user's own interpreter (the CONTROL that the test reaches the shebang):
// bundle and npm say their versions. On a tree without filterTrustedDirs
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
			for _, name := range []string{"ruby", "node"} {
				tr.File("/home/mallory/bin/"+name, hostile, testfs.Nobody, testfs.OtherGID, 0o755)
				tr.File("/usr/local/world/"+name, hostile, 0, 0, 0o755)
			}
			// The user's own interpreters: $1 is the script, then its arguments.
			tr.File("/home/u/interp/ruby", "#!/bin/sh\necho 'Bundler version 2.8.1 2025-01-01 00:00:00'\n", testfs.UID, testfs.UserGID, 0o755)
			tr.File("/home/u/interp/node", "#!/bin/sh\nif [ \"$2\" = --version ]; then echo 11.12.0; else echo /etc/npmrc; fi\n", testfs.UID, testfs.UserGID, 0o755)
			// The trusted tools: the user's bundle and root's npm.
			tr.File("/home/u/.local/bin/bundle", "#!/usr/bin/env ruby\n", testfs.UID, testfs.UserGID, 0o755)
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
			got := runWith(res, trust.User(testfs.UID), "/home/u", "/", testfs.UID, env, sys)
			if b, err := os.ReadFile(marker); err == nil {
				t.Fatalf("an interpreter in %s ran as the user:\n%s", c.hostile, b)
			}
			if got.BundlerVersion == nil || got.BundlerVersion.String() != "2.8.1" {
				t.Errorf("CONTROL: bundle through the user's own ruby = %v; want 2.8.1", got.BundlerVersion)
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
				if p, err := os.FindProcess(pid); err == nil {
					p.Kill()
				}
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

// Checkpoint 2 demo found yarn/pnpm corepack shims performing 54 outbound
// connect() calls and writing 618 cache files during preflight. Ensure
// buildChildEnv sets offline/no-prompt flags so probing never downloads.
func TestChildEnvDisablesCorepackAndNetwork(t *testing.T) {
	env := buildChildEnv("/home/u", []string{"/usr/bin"})
	want := []string{
		"COREPACK_ENABLE_NETWORK=0",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"COMPOSER_DISABLE_NETWORK=1",
		"DO_NOT_TRACK=1",
	}
	for _, w := range want {
		key, _, _ := strings.Cut(w, "=")
		count := 0
		for _, kv := range env {
			if strings.HasPrefix(kv, key+"=") {
				count++
				if kv != w {
					t.Errorf("got %q; want %q", kv, w)
				}
			}
		}
		if count != 1 {
			t.Errorf("%s set %d times in %q; want 1", key, count, env)
		}
	}
}

// P1R2-2 (r2-p9-probe-raw-gpath): NpmGlobalConfig is normalized via cleanAbsEnv.
func TestProbeCleansNpmGlobalConfig(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin", "/usr/local/etc", "/home/u")
	tr.File("/usr/bin/npm", "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 11.10.0; exit 0; fi\necho /usr/local//etc/./npmrc\n", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	sys := &sysDirs{binDirs: []string{"/usr/bin"}, etcXDG: "/etc/xdg"}
	got := runWith(r, trust.Root(), "/home/u", "/", 0, map[string]string{"PATH": "/usr/bin"}, sys)
	if got.NpmGlobalConfig != "/usr/local/etc/npmrc" {
		t.Fatalf("NpmGlobalConfig = %q; want /usr/local/etc/npmrc", got.NpmGlobalConfig)
	}
}

// S3C2-7 (D7, v2 parity): the npm version lines are tasks/npm_versions.yml's.
// The first npm's first line counts when it looks like a version
// ([0-9]*.[0-9]*.[0-9]*), else the answer is "-"; only X.Y.Z lines are kept
// as versions (sch_npm_versions), so a pre-release npm is dropped and the next
// one is the first, not read as its X.Y.Z. package.json versions are cut as
// v2's sed cuts them. The npm named in the skipped-protection note is the one
// whose whole answer is X.Y.Z (tasks/npm.yml). On 4ac513c 11.10.0-rc.1 was
// read as 11.10.0.
func TestNpmVersionLinesAreV2s(t *testing.T) {
	for _, c := range []struct {
		name, first, second, pkg string
		lines, versions          string
		note                     string
	}{
		{"release", "11.10.0", "", "", "11.10.0", "11.10.0", "11.10.0"},
		{"pre-release first", "11.10.0-rc.1", "", "", "11.10.0-rc.1", "", ""},
		{"pre-release first, then a release", "11.10.0-rc.1", "11.5.0", "", "11.10.0-rc.1 11.5.0", "11.5.0", ""},
		{"pre-release second", "11.5.0", "11.9.0-beta.0", "", "11.5.0 11.9.0-beta.0", "11.5.0", "11.5.0"},
		{"not a version", "v11.0.0", "11.5.0", "", "-", "", ""},
		{"nothing", "", "11.5.0", "", "-", "", ""},
		{"blank first line", "\n11.5.0", "", "", "-", "", ""},
		{"trailing space", "11.5.0 ", "", "", "11.5.0 ", "", "11.5.0"},
		{"package.json pre-release", "11.5.0", "", "11.4.0-next.1", "11.5.0 11.4.0", "11.5.0 11.4.0", "11.5.0"},
		{"package.json two parts", "11.5.0", "", "11.4", "11.5.0 11.4", "11.5.0", "11.5.0"},
		{"another one first in PATH", "8.5.1", "", "in PATH 11.21.3", "8.5.1 11.21.3", "8.5.1 11.21.3", "8.5.1"},
		{"package.json four parts", "11.5.0", "", "11.4.0.1", "11.5.0 11.4.0.1", "11.5.0", "11.5.0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{"bin", "sbin", "home/u/.nvm/versions/node/v24.0.0/lib/node_modules/npm"} {
				if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			say := func(s string) string {
				return "if [ \"$1\" = --version ]; then printf '%s\\n' '" + strings.ReplaceAll(s, "\n", "' '") + "'; fi"
			}
			if c.first == "" {
				writeFakeTool(t, filepath.Join(root, "bin"), "npm", "exit 0")
			} else {
				writeFakeTool(t, filepath.Join(root, "bin"), "npm", say(c.first))
			}
			sys := &sysDirs{etcXDG: "/no", binDirs: []string{"/bin"}, npmBins: []string{"/bin/npm"}, pnpmDirs: []string{"/bin"}, nPrefixRoot: "/no"}
			if c.second != "" {
				writeFakeTool(t, filepath.Join(root, "sbin"), "npm", say(c.second))
				sys.npmBins = append(sys.npmBins, "/sbin/npm")
			}
			path := "/bin"
			if v, ok := strings.CutPrefix(c.pkg, "in PATH "); ok {
				if err := os.MkdirAll(filepath.Join(root, "home/u/node/bin"), 0o755); err != nil {
					t.Fatal(err)
				}
				writeFakeTool(t, filepath.Join(root, "home/u/node/bin"), "npm", say(v))
				path = "/home/u/node/bin:/bin"
			} else if c.pkg != "" {
				p := filepath.Join(root, "home/u/.nvm/versions/node/v24.0.0/lib/node_modules/npm/package.json")
				if err := os.WriteFile(p, []byte("{\n  \"name\": \"npm\",\n  \"version\": \""+c.pkg+"\"\n}\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			resolver, err := trust.Open(root)
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			uid := os.Geteuid()
			pol := trust.User(uid)
			if uid == 0 {
				pol = trust.Root()
			}
			r := runWith(resolver, pol, "/home/u", "/", uid, map[string]string{"PATH": path}, sys)
			var vs []string
			for _, v := range r.NpmVersions {
				vs = append(vs, v.String())
			}
			note := ""
			if r.NpmVersion != nil {
				note = r.NpmVersion.String()
			}
			if got := strings.Join(r.NpmVersionLines, " "); got != c.lines || strings.Join(vs, " ") != c.versions || note != c.note {
				t.Fatalf("lines %q versions %q note %q; want %q %q %q", got, vs, note, c.lines, c.versions, c.note)
			}
		})
	}
}
