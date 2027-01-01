//go:build linux || darwin

package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Planning needs no Python version to render any setting. Even a launcher
// invoked just for --version can run startup code. The installed Bundler
// control proves the search path and command execution are working.
func TestDiscoveryDoesNotQueryPythonTools(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	marker := filepath.Join(t.TempDir(), "started")
	for _, name := range []string{"python", "python3", "pip", "pip3", "poetry"} {
		writeFakeTool(t, bin, name, "echo "+name+" >> '"+marker+"'\necho 3.10.0")
	}
	writeFakeTool(t, bin, "bundle", "echo 'Bundler version 4.0.13'")
	uid := os.Geteuid()
	res := runWith(r, trust.User(uid), "/home/u", "/", uid, nil, &sysDirs{binDirs: []string{"/bin"}})
	if res.BundlerVersion == nil || res.BundlerVersion.String() != "4.0.13" {
		t.Fatal("installed tool control failed")
	}
	if data, err := os.ReadFile(marker); !os.IsNotExist(err) {
		t.Errorf("unexpected launch during discovery %q (read error %v)", data, err)
	}
	s := render.Defaults()
	on := true
	s.AgentHost, s.PythonSafePath = true, &on
	notes := strings.Join(SkippedProtections(s, res), "\n")
	for _, want := range []string{"pip 26.0+", "Poetry 2.4.0+", "Python 3.11+"} {
		if !strings.Contains(notes, want) {
			t.Errorf("missing requirement %q in %q", want, notes)
		}
	}
}

func TestPythonRequirementNotes(t *testing.T) {
	s := render.Defaults()
	s.AgentHost = true
	disabled := false
	s.PythonSafePath = &disabled
	notes := func(r Result) string {
		return strings.Join(SkippedProtections(s, r), "\n")
	}
	if got := notes(Result{Probed: true}); got != "sch finds no uv, so the uv age gate is a fixed date. Run sch apply again after you install uv" {
		t.Errorf("no Python commands or safe path setting, got %q", got)
	}
	if got := notes(Result{Probed: true, PipCandidate: true}); !strings.Contains(got, "pip 26.0+") ||
		!strings.Contains(got, "support not checked") || strings.Contains(got, "Poetry") || strings.Contains(got, "PYTHONSAFEPATH") {
		t.Errorf("pip requirement only, got %q", got)
	}
	s.PipAgeGate = false
	if got := notes(Result{Probed: true, PipCandidate: true, HasPoetry: true}); !strings.Contains(got, "Poetry 2.4.0+") ||
		!strings.Contains(got, "version not checked") || strings.Contains(got, "pip") {
		t.Errorf("Poetry requirement only, got %q", got)
	}
	s.PythonSafePath = nil
	if got := notes(Result{}); got != "" {
		t.Errorf("discovery skipped, got %q", got)
	}
	s.AgentHost = true
	if got := notes(Result{Probed: true}); strings.Contains(got, "PYTHONSAFEPATH") {
		t.Errorf("an agent host does not set it, got %q", got)
	}
	s.AgentHost = false
	enabled := true
	s.PythonSafePath = &enabled
	if got := notes(Result{Probed: true}); !strings.Contains(got, "PYTHONSAFEPATH requires Python 3.11+") {
		t.Errorf("the setting is on, got %q", got)
	}
}

func TestDiscoveryPipCandidates(t *testing.T) {
	for _, name := range []string{"pip", "pip3", "python3", "unrelated"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0755); err != nil {
				t.Fatal(err)
			}
			writeFakeTool(t, bin, name, "exit 1")
			r, err := trust.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			uid := os.Geteuid()
			result := runWith(r, trust.User(uid), "/home/u", "/", uid, nil, &sysDirs{binDirs: []string{"/bin"}})
			if !result.Probed || result.PipCandidate != (name != "unrelated") || result.HasPoetry {
				t.Errorf("unexpected requirements with only %s installed", name)
			}
		})
	}
}
