package wrapper

import (
	"os"
	filepath "path"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestArguments(t *testing.T) {
	at := around(t, "/home/u/app", map[string]string{"/home/u/app/Cargo.toml": "[package]\n", "/home/u/app/Cargo.lock": ""})
	for _, tt := range []struct {
		name, in, want string
		sfw            bool
	}{
		{"bun", "run file.ts", "--no-install run file.ts", false},
		{"bun", "--cwd install run x", "--no-install --cwd install run x", false},
		{"bun", "-- install", "--no-install -- install", false},
		{"bun", "--cwd . add foo", "--cwd . add foo", false},
		{"bun", "x foo", "x --no-install foo", false},
		{"bunx", "foo -- rm", "--no-install foo -- rm", false},
		{"bunx", "--version", "--version", false},
		{"composer", "-d run install", "--no-plugins --no-scripts -d run install", false},
		{"composer", "run-script build", "--no-plugins run-script build", false},
		{"composer", "-d ./app test", "--no-plugins -d ./app test", false},
		{"composer", "test --filter Foo", "--no-plugins test --filter Foo", false},
		{"composer", "--version", "--no-plugins --no-scripts --version", false},
		{"composer", "req x", "--no-plugins --no-scripts req x", false},
		{"composer", "UP", "--no-plugins --no-scripts UP", false},
		{"composer", "re", "--no-plugins --no-scripts re", false},
		{"deno", "-L debug run file", "-L debug run --minimum-dependency-age=P3D file", false},
		{"deno", "run --minimum-dependency-age=P4D file", "run --minimum-dependency-age=P4D file", false},
		{"deno", "run --minimum-dependency-age 4260 file", "run --minimum-dependency-age 4260 file", false},
		{"deno", "run --minimum-dependency-age=P1D file", "REFUSE", false},
		{"deno", "x foo -- --allow-scripts", "x --ignore-scripts --minimum-dependency-age=P3D foo -- --allow-scripts", false},
		{"deno", "x --allow-scripts foo", "REFUSE", false},
		{"deno", "x --ignore-scripts=foo x", "REFUSE", false},
		{"deno", "main.ts x", "--minimum-dependency-age=P3D main.ts x", false},
		{"deno", "npm:tool", "--minimum-dependency-age=P3D npm:tool", false},
		{"deno", "info lib.ts", "info --minimum-dependency-age=P3D lib.ts", false},
		{"deno", "check a.ts", "check --minimum-dependency-age=P3D a.ts", false},
		{"deno", "i", "i --minimum-dependency-age=P3D", false},
		{"deno", "fmt file", "fmt file", false},
		{"cargo", "+nightly --color always b", "+nightly --color always b --locked", true},
		{"cargo", "install foo", "install --locked foo", true},
		{"cargo", "test -- --locked", "test --locked -- --locked", true},
		{"cargo", "fetch --frozen", "fetch --frozen", true},
		{"cargo", "check --locked", "check --locked", true},
		{"cargo", "build --offline", "build --offline", true},
		{"cargo", "generate-lockfile", "generate-lockfile", true},
		{"cargo", "update", "update", true},
		{"cargo", "--version", "--version", false},
		{"npm", "--registry run install", "--registry run install", true},
		{"npm", "ci", "ci", true},
		{"npm", "config get registry", "config get registry", false},
		{"npm", "--version", "--version", false},
		{"pip", "install foo", "REFUSE", false},
		{"pip3", "install foo", "REFUSE", false},
	} {
		t.Run(tt.name+" "+tt.in, func(t *testing.T) {
			in := strings.Fields(tt.in)
			before := slices.Clone(in)
			for _, intel := range []string{"sfw", "none"} {
				p := Policy{Hours: 71, Intel: intel, Deno: "2.9.2"}
				got, proxy, err := p.arguments(tt.name, in, at)
				if (err != nil) != (tt.want == "REFUSE") || (err == nil && !slices.Equal(got, strings.Fields(tt.want))) || proxy != (tt.sfw && intel == "sfw") || !slices.Equal(in, before) {
					t.Fatalf("%s: %q proxy=%v err=%v, want %q", intel, got, proxy, err, tt.want)
				}
			}
		})
	}
}

// around is a call made in work, with these files on the machine. A lock file
// is newer than the others, unless it says "old".
func around(t *testing.T, work string, files map[string]string) place {
	t.Helper()
	tr := testfs.New(t)
	for path, text := range files {
		tr.Dirs(filepath.Dir(path))
		tr.File(path, text, 0, 0, 0o644)
		when := time.Unix(1_700_000_000, 0)
		if text == "old" {
			when = when.Add(-time.Minute)
		} else if strings.HasSuffix(path, ".lock") {
			when = when.Add(time.Minute)
		}
		if err := os.Chtimes(tr.Path(path), when, when); err != nil {
			t.Fatal(err)
		}
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return place{r: r, work: work, home: "/home/u", env: map[string]string{}, say: func(string) {}}
}

// A project without a lock file is built as usual, and one with a lock file
// keeps to it. A project's own workspace ends the search.
func TestCargoLock(t *testing.T) {
	const toml = "[package]\nname = \"a\"\n"
	files := map[string]string{
		"/home/u/new/Cargo.toml": toml, "/home/u/old/Cargo.toml": toml, "/home/u/old/Cargo.lock": "", "/home/u/old/src/main.rs": "",
		"/home/u/old/fuzz/Cargo.toml":  toml + "\n[workspace]\nmembers = [\".\"]\n",
		"/home/u/old/tools/Cargo.toml": toml, // of its own, not of a workspace
		"/home/u/ws/Cargo.toml": "[package]\nname = \"ws\"\nexclude = [\"m\"]\n[workspace]\nmembers = [\"m\", \"skip/yes\"]\n" +
			"exclude = [\n  # \"m\",\n  \"skip\", 'other'\n]\n[dependencies]\nx = { workspace = true }\n",
		"/home/u/ws/Cargo.lock": "", "/home/u/ws/m/Cargo.toml": toml + "[dependencies]\nx.workspace = true\n", "/home/u/ws/m/src/a.rs": "",
		"/home/u/ws/skip/a/Cargo.toml": toml, "/home/u/ws/skip/yes/Cargo.toml": toml, "/home/u/ws/skipped/Cargo.toml": toml,
		"/home/u/ws/other/Cargo.toml": toml, "/home/u/ws/other/Cargo.lock": "",
		"/home/u/far/Cargo.toml": "[package]\nname = \"far\"\nworkspace = \"../ws\"\n",
	}
	for _, tt := range []struct {
		work, in string
		locked   bool
	}{
		{"/home/u/new", "build", false},
		{"/home/u/old", "build", true},
		{"/home/u/old/src", "run", true},
		{"/home/u/old/tools", "test", false},
		{"/home/u/ws", "build", true},
		{"/home/u/ws/m/src", "test", true},
		{"/home/u/ws/skip/a", "build", false},
		{"/home/u/ws/skip/yes", "build", true},
		{"/home/u/ws/skipped", "build", true},
		{"/home/u/ws/other", "build", true},
		{"/home/u/far", "build", true},
		{"/home/u", "build", false},
		{"/home/u/old/fuzz", "build", false},
		{"/home/u/new", "build --manifest-path ../old/Cargo.toml", true},
		{"/home/u/new", "build --manifest-path=/home/u/old/Cargo.toml", true},
		{"/home/u/old", "build --manifest-path /home/u/new/Cargo.toml", false},
		{"/home/u/new", "-C ../old build", true},
		{"/home/u/new", "run -- --manifest-path /home/u/old/Cargo.toml", false},
		{"/home/u/new", "install ripgrep", true},
		{"", "build", false},
	} {
		at, said := around(t, tt.work, files), 0
		at.say = func(string) { said++ }
		got, _, err := Policy{Hours: 48, Intel: "none"}.arguments("cargo", strings.Fields(tt.in), at)
		if err != nil || slices.Contains(got, "--locked") != tt.locked || said != 0 {
			t.Errorf("%s: cargo %s: %q %v, %d lines, want locked %t", tt.work, tt.in, got, err, said, tt.locked)
		}
	}
	at, said := around(t, "/home/u/old/member", map[string]string{"/home/u/old/Cargo.toml": "[workspace]\n", "/home/u/old/Cargo.lock": "old", "/home/u/old/member/Cargo.toml": toml}), ""
	at.say = func(s string) { said = s }
	if got, _, _ := (Policy{Hours: 48, Intel: "none"}).arguments("cargo", []string{"build"}, at); !slices.Contains(got, "--locked") ||
		runtime.GOOS != "windows" && !strings.Contains(said, "cargo update --workspace") { // sch reads no times there, and has no wrappers
		t.Errorf("a newer Cargo.toml: %q, said %q", got, said)
	}
}

// A project's bunfig.toml can switch the flag off for bun run, and for nothing else.
func TestBunFetches(t *testing.T) {
	for text, want := range map[string]int{
		"": 0, "[install]\nauto = \"disable\"\n": 0, "[install]\nauto = false\n": 0, "[install]\n# auto = \"auto\"\n": 0, "[install]\nregistry = \"x\"\n": 0,
		"[install]\nauto = \"auto\"\n": 1, "[install]\n  auto='fallback' # x\n": 1, "install.auto = \"force\"\n": 1, "[install]\nauto = true\n": 1,
	} {
		for in, lines := range map[string]int{"run a.ts": want, "a.ts": 0, "add x": 0} {
			at, said := around(t, "/home/u/app", map[string]string{"/home/u/app/bunfig.toml": text}), 0
			at.say = func(string) { said++ }
			if got, _, err := (Policy{Hours: 48, Intel: "none"}).arguments("bun", strings.Fields(in), at); err != nil || said != lines {
				t.Errorf("%q: bun %s: %q %v, %d lines, want %d", text, in, got, err, said, lines)
			}
		}
	}
}

// What a name stands for depends on the project's composer.json.
func TestComposerNames(t *testing.T) {
	const json = `{"scripts":{"test":"phpunit","check":["@test"],"req":"x","post-install-cmd":"y"},"scripts-aliases":{"test":["i","t"]}}`
	files := map[string]string{"/home/u/app/composer.json": json, "/home/u/app/src/a.php": "", "/home/u/other/composer.json": `{"scripts":[]}`, "/home/u/composer.json": json}
	for _, tt := range []struct{ work, in, want string }{
		{"/home/u/app", "test --filter Foo", "--no-plugins test --filter Foo"},
		{"/home/u/app", "t", "--no-plugins t"},
		{"/home/u/app", "install", "--no-plugins --no-scripts install"},
		{"/home/u/app", "check", "REFUSE"},
		{"/home/u/app", "req x", "REFUSE"},
		{"/home/u/app", "i", "REFUSE"},
		{"/home/u/app/src", "req x", "REFUSE"},
		{"/home/u/app", "-d ../other req x", "--no-plugins --no-scripts -d ../other req x"},
		{"/home/u/other", "req x", "--no-plugins --no-scripts req x"},
		{"/home/u/other", "req x --working-dir=/home/u/app", "REFUSE"},
		{"/home/u/new", "req x", "--no-plugins --no-scripts req x"}, // not from the home folder
		{"/home/u/app", "post-install-cmd", "--no-plugins post-install-cmd"},
	} {
		got, _, err := Policy{Hours: 48, Intel: "none"}.arguments("composer", strings.Fields(tt.in), around(t, tt.work, files))
		if (err != nil) != (tt.want == "REFUSE") || err == nil && strings.Join(got, " ") != tt.want {
			t.Errorf("%s: composer %s: %q %v, want %q", tt.work, tt.in, got, err, tt.want)
		}
	}
}

// Older versions refuse a flag that they do not know, and then do nothing.
func TestOlderTools(t *testing.T) {
	for _, tt := range []struct{ tool, version, in, want string }{
		{"deno", "", "run a.ts", "run a.ts"},
		{"deno", "", "x tool", "REFUSE"},
		{"deno", "2.4.4", "run a.ts", "run a.ts"},
		{"deno", "2.4.4", "a.ts", "a.ts"},
		{"deno", "2.5.5", "run a.ts", "run --minimum-dependency-age=P2D a.ts"},
		{"deno", "2.8.2", "info a.ts", "info a.ts"},
		{"deno", "2.8.2", "x tool", "REFUSE"},
		{"deno", "2.8.3", "x tool", "x --ignore-scripts --minimum-dependency-age=P2D tool"},
		{"composer", "2.1.14", "show", "--no-plugins show"},
		{"composer", "2.1.14", "up", "--no-plugins up --no-scripts"},
		{"composer", "2.1.14", "-d x install a", "--no-plugins -d x install --no-scripts a"},
		{"composer", "2.2.0", "show", "--no-plugins --no-scripts show"},
	} {
		p := Policy{Hours: 48, Intel: "none", Deno: tt.version, Composer: tt.version}
		if back, err := Parse([]byte(p.Marshal())); err != nil || back != p {
			t.Fatal(back, err)
		}
		got, _, err := p.arguments(tt.tool, strings.Fields(tt.in), around(t, "/home/u", nil))
		if (err != nil) != (tt.want == "REFUSE") || err == nil && strings.Join(got, " ") != tt.want {
			t.Errorf("%s %s %s: %q %v, want %q", tt.tool, tt.version, tt.in, got, err, tt.want)
		}
	}
	at := around(t, "/home/u", nil)
	at.npmrcDays = 30
	if got, _, _ := (Policy{Hours: 48, Intel: "none", Deno: "2.9.2"}).arguments("deno", []string{"run", "a.ts"}, at); !slices.Contains(got, "--minimum-dependency-age=P30D") {
		t.Errorf("the longer wait of ~/.npmrc is lost: %q", got)
	}
	for _, tt := range []struct {
		tool, made, now string
		fits            bool
	}{{"deno", "2.5.5", "2.8.2", true}, {"deno", "2.5.5", "2.8.3", false}, {"deno", "", "2.9.0", false}, {"deno", "", "2.4.0", true}, {"composer", "2.1.0", "2.2.0", false}, {"composer", "2.3.0", "2.11.0", true}, {"bun", "", "1.0.0", true}} {
		if Fits(tt.tool, tt.made, policy.MustVersion(tt.now)) != tt.fits {
			t.Errorf("Fits(%q, %q, %q) is not %t", tt.tool, tt.made, tt.now, tt.fits)
		}
	}
}

func TestPolicy(t *testing.T) {
	p := Policy{Hours: 48, Intel: "sfw", Firewall: "/opt/bin/sfw", Deno: "2.9.2", Composer: "2.11.4"}
	if got, err := Parse([]byte(p.Marshal())); err != nil || p != got {
		t.Fatal(got, err)
	}
	for _, bad := range []Policy{{Hours: 0, Intel: "none"}, {Hours: 48, Intel: "sfw"}, {Hours: 48, Intel: "none", Firewall: "/bin/sfw"}, {Hours: 48, Intel: "sfw", Firewall: "./sfw"}, {Hours: 48, Intel: "sfw", Firewall: "/bin/../sfw"}, {Hours: 48, Intel: "other"}, {Hours: 48, Intel: "none", Deno: "x"}, {Hours: 48, Intel: "none", Composer: "2.1.0 "}} {
		if _, err := Parse([]byte(bad.Marshal())); err == nil {
			t.Fatal(bad)
		}
	}
	if got := Unwrapped("/home/u/.sch/bin:/usr/bin:/home/u/.sch/bin/:/bin", "/home/u"); got != "/usr/bin:/bin" {
		t.Fatal(got)
	}
}
