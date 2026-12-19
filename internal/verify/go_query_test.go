//go:build linux || darwin

package verify

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Exercise the actual Go toolchain in the unprivileged CI pass. Only the
// compiler distribution's go can run. Discovery and HOME use a fake root.
func TestGoQueriesDoNotInitializeTelemetry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the real Go query is for the unprivileged test pass")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(base, "home", "u")
	cfg := filepath.Join(home, ".config", "go")
	if runtime.GOOS == "darwin" {
		cfg = filepath.Join(home, "Library", "Application Support", "go")
	}
	bin := filepath.Join(base, "usr", "bin", "go")
	for _, dir := range []string{cfg, filepath.Dir(bin)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(bin, []byte("marker"), 0700); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, db := range []string{"sum.golang.org", "off"} {
		if err := os.WriteFile(filepath.Join(cfg, "env"), []byte("GOTOOLCHAIN=local\nGOSUMDB="+db+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		rep := Run(Options{
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.User(os.Geteuid()), EUID: os.Geteuid(),
			Home: "/home/u", Now: fixedNow, Env: map[string]string{"PATH": "/usr/bin"},
			RunToolFn: func(tool string, env []string, args ...string) (string, bool) {
				if tool != bin {
					t.Fatalf("unexpected executable %s", tool)
				}
				calls++
				return probe.RunTool(filepath.Join(runtime.GOROOT(), "bin", "go"), env, args...)
			},
		})
		want := StatusOK
		if db == "off" {
			want = StatusGAP
		}
		if got := findRow(t, rep, "go checksum verification"); calls != 2 || got.Status != want || got.Evidence != EvidenceParsed {
			t.Fatalf("GOSUMDB=%s, calls=%d, row=%+v", db, calls, got)
		}
		if got := findRow(t, rep, "go toolchain switching"); got.Status != StatusOK {
			t.Fatalf("toolchain setting lost: %+v", got)
		}
		if _, err := os.Lstat(filepath.Join(cfg, "telemetry")); !os.IsNotExist(err) {
			t.Errorf("go env must leave the telemetry directory absent, stat error: %v", err)
		}
	}
}
