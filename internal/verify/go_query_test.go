//go:build linux || darwin || windows

package verify

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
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
	bin, compiler := filepath.Join(base, "usr", "bin", "go"), filepath.Join(runtime.GOROOT(), "bin", "go")
	if goosWindows {
		cfg = filepath.Join(home, "AppData", "Roaming", "go")
		bin, compiler = bin+".exe", compiler+".exe"
	}
	for _, dir := range []string{cfg, filepath.Dir(bin)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(bin, []byte("marker"), 0700); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(unix.FromNative(base))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tc := range []struct {
		setting string
		session map[string]string
		want    string
	}{
		{"", nil, StatusOK},
		{"GOSUMDB=off", nil, StatusGAP},
		{"GOFLAGS=-modfile=" + filepath.Join(home, "other.mod"), nil, StatusGAP},
		{"GOFLAGS=-modfile=other.mod -modfile=", nil, StatusOK},
		{"GOFLAGS=-modfile=other.mod", map[string]string{"GOFLAGS": "-modfile="}, StatusOK},
		{"GOWORK=" + filepath.Join(home, "other.work"), nil, StatusGAP},
		{"GOFLAGS=-modfile=" + filepath.Join(home, "other.mod"), map[string]string{"GOFLAGS": "-mod=readonly"}, StatusOK},
		{"GOWORK=" + filepath.Join(home, "other.work"), map[string]string{"GOWORK": "off"}, StatusOK},
	} {
		if err := os.WriteFile(filepath.Join(cfg, "env"), []byte("GOTOOLCHAIN=local\nGOSUMDB=sum.golang.org\n"+tc.setting+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		session := maps.Clone(fixtureEnv)
		maps.Copy(session, tc.session)
		rep := Run(Options{blockSource: true,
			Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.User(unix.Geteuid()), EUID: unix.Geteuid(),
			Home: "/home/u", Now: fixedNow, Env: session,
			RunToolFn: func(tool string, env []string, args ...string) (string, bool) {
				if tool != unix.FromNative(bin) {
					t.Fatalf("unexpected executable %s", tool)
				}
				calls++
				return probe.RunTool(unix.FromNative(compiler), env, args...)
			},
		})
		if got := findRow(t, rep, "go checksum verification"); calls != 2 || got.Status != tc.want || got.Evidence != EvidenceParsed {
			t.Fatalf("setting=%s, calls=%d, row=%+v", tc.setting, calls, got)
		}
		if got := findRow(t, rep, "go toolchain switching"); got.Status != StatusOK {
			t.Fatalf("toolchain setting lost: %+v", got)
		}
		if _, err := os.Lstat(filepath.Join(cfg, "telemetry")); !os.IsNotExist(err) {
			t.Errorf("go env must leave the telemetry directory absent, stat error: %v", err)
		}
	}
}
