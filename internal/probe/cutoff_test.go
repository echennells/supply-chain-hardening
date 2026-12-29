//go:build linux || darwin || windows

package probe

import (
	"os"
	filepath "path"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// cutoffHost runs the discovery in a tree with the given files: a path with
// its content, a link ("-> target"), or a program that prints ("! text").
func cutoffHost(t *testing.T, files map[string]string, path string) Result {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	files["/home/u/x"], files["/bin/x"] = "", ""
	for p, s := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if to, ok := strings.CutPrefix(s, "-> "); ok {
			err = os.Symlink(to, full)
		} else if says, ok := strings.CutPrefix(s, "! "); ok {
			err = os.WriteFile(full, []byte("#!/bin/sh\necho '"+says+"'\n"), 0o755)
		} else {
			err = os.WriteFile(full, []byte(s), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	uid := os.Geteuid()
	return runWith(r, trust.User(uid), "/home/u", "/", uid, map[string]string{"PATH": path, "PYENV_ROOT": "/opt/pyenv", "MISE_DATA_DIR": miseDir(files)},
		&sysDirs{binDirs: []string{"/bin"}, pnpmDirs: []string{"/usr/local/bin", "/usr/bin"}})
}

// miseDir moves mise's folder in the tests that have one at /m.
func miseDir(files map[string]string) string {
	for f := range files {
		if strings.HasPrefix(f, "/m/") {
			return "/m"
		}
	}
	return ""
}

// uv.toml says the wait itself only if every uv that is found takes it: an
// older one refuses the whole file, and with it the other settings.
func TestUVDateOnly(t *testing.T) {
	const old, first, new = "! uv 0.9.16 (a63e5b62e 2025-12-06)", "! uv 0.9.17 (2b5d65e61 2025-12-09)", "! uv 0.14.0"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"0.9.17", map[string]string{"/usr/bin/uv": first}, ""},
		{"0.9.16", map[string]string{"/usr/bin/uv": old}, `/usr/bin/uv, which is uv 0.9.16`},
		{"an old one after a new one", map[string]string{"/usr/local/bin/uv": new, "/home/u/.local/bin/uv": old}, `/home/u/.local/bin/uv, which is uv 0.9.16`},
		{"an old one of cargo, off PATH", map[string]string{"/usr/bin/uv": new, "/home/u/.cargo/bin/uv": old}, `/home/u/.cargo/bin/uv, which is uv 0.9.16`},
		{"an old one on PATH only", map[string]string{"/usr/bin/uv": new, "/opt/t/uv": old}, `/opt/t/uv, which is uv 0.9.16`},
		{"an old one that a tool brought along", map[string]string{"/usr/bin/uv": new, "/home/u/.local/share/pipx/venvs/hatch/bin/uv": old}, `/home/u/.local/share/pipx/venvs/hatch/bin/uv, which is uv 0.9.16`},
		{"a new one that a tool brought along", map[string]string{"/usr/bin/uv": new, "/home/u/.local/share/pipx/venvs/hatch/bin/uv": first}, ""},
		{"an old one that mise keeps for a project", map[string]string{"/usr/bin/uv": new, "/home/u/.local/share/mise/installs/uv/0.9.16/uv-x86_64-unknown-linux-musl/uv": old}, `/home/u/.local/share/mise/installs/uv/0.9.16/uv-x86_64-unknown-linux-musl/uv, which is uv 0.9.16`},
		{"an old one of mise without that folder", map[string]string{"/usr/bin/uv": new, "/home/u/.local/share/mise/installs/uv/0.9.16/uv": old}, `/home/u/.local/share/mise/installs/uv/0.9.16/uv, which is uv 0.9.16`},
		{"an old one that asdf keeps", map[string]string{"/usr/bin/uv": new, "/home/u/.asdf/installs/uv/0.9.16/bin/uv": old}, `/home/u/.asdf/installs/uv/0.9.16/bin/uv, which is uv 0.9.16`},
		{"new ones of both", map[string]string{"/usr/bin/uv": new, "/home/u/.local/share/mise/installs/uv/0.14.0/uv-x86_64-unknown-linux-musl/uv": new, "/home/u/.asdf/installs/uv/0.9.17/bin/uv": first}, ""},
		{"an old one in the folder that MISE_DATA_DIR names", map[string]string{"/usr/bin/uv": new, "/m/installs/uv/0.9.16/uv": old}, `/m/installs/uv/0.9.16/uv, which is uv 0.9.16`},
		{"no version", map[string]string{"/usr/bin/uv": "! hello"}, `/usr/bin/uv, which does not say its version`},
		{"two new ones", map[string]string{"/usr/bin/uv": new, "/home/u/.local/bin/uv": first}, ""},
		{"Homebrew's folder says it", map[string]string{"/usr/bin/uv": new, "/opt/t/uv": "-> ../../b/Cellar/uv/0.14.0/bin/uv", "/b/Cellar/uv/0.14.0/bin/uv": "! never asked"}, ""},
		{"only Homebrew's", map[string]string{"/opt/t/uv": "-> ../../b/Cellar/uv/0.14.0/bin/uv", "/b/Cellar/uv/0.14.0/bin/uv": "! never asked"}, ""},
		{"Homebrew's folder of an old one", map[string]string{"/usr/bin/uv": new, "/opt/t/uv": "-> ../../b/Cellar/uv/0.9.16_1/bin/uv", "/b/Cellar/uv/0.9.16_1/bin/uv": old}, `/opt/t/uv, which is uv 0.9.16`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := cutoffHost(t, tc.files, "/opt/t:/usr/bin")
			if !res.HasUV || res.UVDateOnly != tc.want || res.DiscoveryWithheld {
				t.Errorf("found %v, %q, want %q (withheld %v)", res.HasUV, res.UVDateOnly, tc.want, res.DiscoveryWithheld)
			}
			s := render.Defaults()
			s.Decisions.UVRelative = res.UVDateOnly == ""
			notes := strings.Join(SkippedProtections(s, res), "\n")
			if tc.want != "" != strings.Contains(notes, "The uv age gate is a fixed date. Only the next sch apply moves it, because of "+tc.want) {
				t.Errorf("notes: %q", notes)
			}
		})
	}
	t.Run("none", func(t *testing.T) {
		res := cutoffHost(t, map[string]string{}, "/usr/bin")
		if notes := strings.Join(SkippedProtections(render.Defaults(), res), "\n"); res.HasUV || !strings.Contains(notes, "Run sch apply again after you install uv") {
			t.Errorf("found %v, notes %q", res.HasUV, notes)
		}
		if notes := strings.Join(SkippedProtections(render.Defaults(), Result{}), "\n"); strings.Contains(notes, "uv") {
			t.Errorf("root did not look, but says %q", notes)
		}
	})
	// "/opt/link/../bin" is /srv/bin here, and not /opt/bin with its new uv.
	t.Run("a folder behind ..", func(t *testing.T) {
		files := map[string]string{"/usr/bin/uv": new, "/opt/bin/uv": new, "/opt/link": "-> ../srv/x", "/srv/x/f": "", "/srv/bin/uv": old}
		if res := cutoffHost(t, files, "/opt/link/../bin:/usr/bin"); res.UVDateOnly != "/opt/link/../bin/uv, which sch does not run" {
			t.Errorf("%q", res.UVDateOnly)
		}
	})
	t.Run("a doubled slash", func(t *testing.T) {
		if res := cutoffHost(t, map[string]string{"/opt/t/uv": new}, "/opt//t/:/usr/bin"); res.UVDateOnly != "" {
			t.Errorf("%q", res.UVDateOnly)
		}
	})
	// One in a folder that others can write is not run, so it counts as old.
	t.Run("a folder open to others", func(t *testing.T) {
		if res := cutoffHost(t, map[string]string{"/usr/bin/uv": new}, "/usr/bin"); res.UVDateOnly != "" {
			t.Fatalf("CONTROL: %q", res.UVDateOnly)
		}
		root := t.TempDir()
		for _, d := range []string{"/open", "/home/u", "/bin"} {
			if err := os.MkdirAll(root+d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeFakeTool(t, root+"/bin", "uv", "echo uv 0.14.0")
		writeFakeTool(t, root+"/open", "uv", "touch '"+root+"/ran'; echo uv 0.14.0")
		if err := os.Chmod(root+"/open", 0o777); err != nil {
			t.Fatal(err)
		}
		r, err := trust.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		uid := os.Geteuid()
		res := runWith(r, trust.User(uid), "/home/u", "/", uid, map[string]string{"PATH": "/open:/bin"}, &sysDirs{binDirs: []string{"/bin"}})
		if _, err := os.Stat(root + "/ran"); err == nil || res.UVDateOnly != `/open/uv, which sch does not run` {
			t.Errorf("%q, ran %v", res.UVDateOnly, err == nil)
		}
	})
}

// pip 26.0 stops with an error at a wait in days, so any such pip that is
// found, installed or kept for new environments, gives a date. So does Python
// 3.9, which gets no later pip.
func TestPipDateOnly(t *testing.T) {
	const py = "/usr/lib/python3.12/"
	for _, tc := range []struct {
		name string
		file string // "" for none
		says string
		date bool
	}{
		{"nothing", "", "", false},
		{"pip 24", py + "site-packages/pip-24.0.dist-info/METADATA", "", false},
		{"pip 26.1", py + "site-packages/pip-26.1.dist-info/METADATA", "", false},
		{"pip 26.3.1", "/usr/lib/python3/dist-packages/pip-26.3.1.dist-info/METADATA", "", false},
		{"python 3.10", "/usr/lib/python3.10/os.py", "", false},
		{"a folder left by python 3.9", "/usr/lib/python3.9/site-packages/x.py", "", false},
		{"virtualenv with a later pip", py + "site-packages/virtualenv/seed/wheels/embed/pip-26.3.1-py3-none-any.whl", "", false},
		{"pipenv with a later pip", py + "site-packages/pipenv/patched/pip/__init__.py", "from x import y\n\n__version__ = \"26.3.1\"\n", false},

		{"pip 26.0", py + "site-packages/pip-26.0.dist-info/METADATA", "", true},
		{"pip 26.0.1", py + "site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"the system's", "/usr/lib/python3/dist-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"below lib64", "/usr/lib64/python3.14/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"the person's", "/home/u/.local/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"what python -m venv installs", "/usr/local/lib/python3.14/ensurepip/_bundled/pip-26.0.1-py3-none-any.whl", "", true},
		{"the same of the distribution", "/usr/share/python-wheels/pip-26.0.1-py3-none-any.whl", "", true},
		{"one more python", "/home/u/.pyenv/versions/3.13.13/lib/python3.13/ensurepip/_bundled/pip-26.0.1-py3-none-any.whl", "", true},
		{"uv's python", "/home/u/.local/share/uv/python/cpython-3.14.4-linux-x86_64-gnu/lib/python3.14/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"virtualenv", "/home/u/.local/share/pipx/venvs/tox/lib/python3.12/site-packages/virtualenv/seed/wheels/embed/pip-26.0.1-py3-none-any.whl", "", true},
		{"the one that pipx runs", "/home/u/.local/share/pipx/shared/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"micromamba", "/home/u/micromamba/envs/x/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"Homebrew's other python", "/opt/homebrew/opt/python@3.13/Frameworks/Python.framework/Versions/3.13/lib/python3.13/ensurepip/_bundled/pip-26.0.1-py3-none-any.whl", "", true},
		{"pipenv", py + "site-packages/pipenv/patched/pip/__init__.py", "from x import y\n\n__version__ = \"26.0.1\"\n", true},
		{"Miniconda's installer for all", "/opt/miniconda3/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"an environment there", "/opt/anaconda3/envs/ml/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"pyenv in another folder", "/opt/pyenv/versions/3.13.13/lib/python3.13/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"the person's on macOS", "/home/u/Library/Python/3.13/lib/python/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"a later pip there", "/home/u/Library/Python/3.13/lib/python/site-packages/pip-26.3.1.dist-info/METADATA", "", false},
		{"behind the link python3.12", "/srv/p12/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"behind the link pip", "/srv/tool/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"behind another link", "/srv/other/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", false},
		{"next to a program on PATH", "/opt/t/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA", "", true},
		{"python 3.9", "/usr/lib/python3.9/os.py", "", true},
		{"python 3.9 of Apple", "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/lib/python3.9/os.py", "", true},
		{"below the link python3", "/srv/py/lib/python3.9/os.py", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"/usr/bin/pip3": "! never asked", "/home/u/v/bin/python3": "-> /srv/py/bin/python3.9", "/srv/py/bin/python3.9": "! never asked",
				"/home/u/v/bin/python3.12": "-> /srv/p12/bin/python3.12", "/srv/p12/bin/python3.12": "! never asked",
				"/home/u/v/bin/pip": "-> /srv/tool/bin/pip", "/srv/tool/bin/pip": "! never asked",
				"/home/u/v/bin/python3.12-config": "-> /srv/other/bin/x", "/srv/other/bin/x": "! never asked"}
			if tc.file != "" {
				files[tc.file] = tc.says
			}
			res := cutoffHost(t, files, "/opt/t/bin:/home/u/v/bin:/usr/bin")
			if (res.PipDateOnly != "") != tc.date {
				t.Fatalf("%q, want a date: %v", res.PipDateOnly, tc.date)
			}
			if _, f, _ := strings.Cut(" "+res.PipDateOnly, " /"); !strings.HasPrefix(tc.file, strings.TrimSuffix("/"+f, "/")) {
				t.Errorf("names %s, not %s", res.PipDateOnly, tc.file)
			}
			s := render.Defaults()
			s.Decisions.PipRelative = res.PipDateOnly == ""
			notes := strings.Join(SkippedProtections(s, res), "\n")
			want := "for a wait in days requires pip 26.1+"
			if tc.date {
				want = "Only the next sch apply moves it, because of " + res.PipDateOnly
			}
			if !strings.Contains(notes, want) {
				t.Errorf("no %q in %q", want, notes)
			}
		})
	}
	// A folder's name is not a pattern.
	files := map[string]string{"/opt/a/lib/python3.12/site-packages/pip-26.0.1.dist-info/METADATA": ""}
	if res := cutoffHost(t, files, "/opt/*/bin:/opt/[a]/bin:/opt/?/bin"); res.PipDateOnly != "" {
		t.Errorf("a pattern in PATH is followed: %q", res.PipDateOnly)
	}
	root := t.TempDir()
	if err := os.MkdirAll(root+"/home/[u]/.local/lib/python3.12/site-packages/pip-26.0.1.dist-info", 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if why := pipDateOnly(r, root, "/home/[u]", nil, nil); why == "" {
		t.Error("a home folder with such a name is not searched")
	}
}
