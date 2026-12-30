package probe

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Others may add files to a folder that is made in C:\ProgramData, or on a second
// drive, and change none. npm.cmd starts the node.exe that lies beside it.
// Through a link, Windows takes that from the folder of the link, and npm.cmd
// started by its own name from its own.
func TestProgramBesideFilesOfOthers(t *testing.T) {
	dir := t.TempDir()
	search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/"}
	for i, c := range []struct {
		program, link string // the folders of the two; "" is no link
		starts        bool
	}{
		{"private", "", true}, {"open", "", false},
		{"private", "links", true}, {"open", "links", false}, {"private", "open", false},
	} {
		folder := func(name string) string { return filepath.Join(dir, strconv.Itoa(i), name) }
		npm := put(t, filepath.Join(folder(c.program), "npm.cmd"), "@echo 1.2.3\r\n")
		if c.link != "" {
			if err := os.Mkdir(folder(c.link), 0o700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(folder(c.link), "npm.cmd")
			if err := os.Symlink(unix.Native(npm), link); err != nil {
				t.Logf("this account may make no symbolic link: %v", err)
				continue
			}
			npm = unix.FromNative(link)
		}
		if _, err := os.Stat(folder("open")); err == nil {
			if out, err := exec.Command("icacls", folder("open"), "/grant", "*S-1-5-32-545:(CI)(WD,AD)").CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		}
		want := ""
		if c.starts {
			want = npm
		}
		if got := search.resolveUserExec(strings.TrimSuffix(npm, ".cmd")); got != want {
			t.Errorf("a program in the folder %q, a link to it in %q: sch would start %q, want %q", c.program, c.link, got, want)
		}
	}
}

// npm.cmd starts the npm in npm's folder for global packages instead of its own.
func TestNpmOfSharedFolder(t *testing.T) {
	const cli, pkg = `node_modules\npm\bin\npm-cli.js`, `node_modules\npm\package.json`
	dir := t.TempDir()
	put(t, filepath.Join(dir, "npm.cmd"), "@echo 1.2.3\r\n")
	put(t, filepath.Join(dir, cli), "")
	put(t, filepath.Join(dir, pkg), `{"name": "npm", "version": "11.0.0"}`)
	npm := unix.FromNative(filepath.Join(dir, "npm.cmd"))
	for _, tc := range []struct {
		name string
		make func(global string) // an answer to npm prefix -g
		want string              // the version, 1.2.3 from npm.cmd itself
	}{
		{"private and empty", func(string) {}, "1.2.3"},
		{"not there yet", func(global string) { os.Remove(global) }, "1.2.3"},
		{"private, with an npm", func(global string) { put(t, filepath.Join(global, cli), "") }, "1.2.3"},
		{"others can add files", func(global string) { grant(t, global, "*S-1-5-32-545:(CI)(WD,AD)") }, "11.0.0"},
		{"others can make it", func(global string) {
			os.Remove(global)
			grant(t, filepath.Dir(global), "*S-1-5-32-545:(CI)(WD,AD)")
		}, "11.0.0"},
		{"others can add files beside the npm", func(global string) {
			put(t, filepath.Join(global, cli), "")
			grant(t, filepath.Join(global, filepath.Dir(cli)), "*S-1-5-32-545:(WD)")
		}, ""},
		{"others can change the npm", func(global string) {
			put(t, filepath.Join(global, cli), "")
			grant(t, filepath.Join(global, cli), "*S-1-5-32-545:M")
		}, ""},
		{"others can change the npm, which has a version", func(global string) {
			put(t, filepath.Join(global, cli), "")
			put(t, filepath.Join(global, pkg), `{"name": "npm", "version": "10.9.0"}`)
			grant(t, filepath.Join(global, cli), "*S-1-5-32-545:M")
		}, "10.9.0"},
	} {
		global := filepath.Join(t.TempDir(), "global")
		if err := os.Mkdir(global, 0o700); err != nil {
			t.Fatal(err)
		}
		tc.make(global)
		put(t, filepath.Join(dir, "node.cmd"), "@type \"%~dp0answer\"\r\n")
		put(t, filepath.Join(dir, "answer"), global+"\r\n")
		search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/", globals: map[string]string{}}
		if out, ok := search.query("npm", npm, nil, "--version"); ok != (tc.want != "") || strings.TrimSpace(out) != tc.want {
			t.Errorf("%s: %q %v, want %q", tc.name, out, ok, tc.want)
		}
		// The npm beside npm.cmd says where the settings are.
		want := unix.FromNative(global)
		if tc.want == "1.2.3" {
			want = "1.2.3"
		}
		if out, ok := search.query("npm", npm, nil, "config", "get", "globalconfig"); !ok || strings.TrimSpace(out) != want {
			t.Errorf("%s: %q %v, want %q", tc.name, out, ok, want)
		}
	}
	// Without an answer nothing is known about that folder.
	put(t, filepath.Join(dir, "node.cmd"), "@exit 1\r\n")
	search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/", globals: map[string]string{}}
	if out, ok := search.query("npm", npm, nil, "--version"); ok {
		t.Errorf("npm was started: %q", out)
	}
}

// Every account can make a folder at the top of a drive.
func TestOnlyOurs(t *testing.T) {
	search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/"}
	own := unix.FromNative(t.TempDir())
	for path, want := range map[string]bool{own + "/x": true, own + "/a/b/x": true, "/C/not-there-yet/a/x": false, "/C/Windows/System32/cmd.exe": true, "/C/Windows/not-there-yet/x": true} {
		if got := search.onlyOurs(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}

// An npm that sch does not ask: its global file is the one that npm would take.
func TestNamedGlobals(t *testing.T) {
	home := t.TempDir()
	own := unix.FromNative(home)
	search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/"}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	drive := unix.FromNative(wd)[:2]
	for _, tc := range []struct{ line, want string }{
		{`prefix=${APPDATA}\npm`, own + "/data/npm/etc/npmrc"},
		{`prefix=${APPDATA}/npm`, own + "/data/npm/etc/npmrc"},
		{`globalconfig=${APPDATA}\npm\npmrc`, own + "/data/npm/npmrc"},
		{`prefix=~\npm`, own + "/npm/etc/npmrc"},
		{`prefix=D:\npm`, "/D/npm/etc/npmrc"},
		// npm's reader takes two backslashes for one, so this is a folder of the drive in use.
		{`prefix=\\server\share\npm`, drive + "/server/share/npm/etc/npmrc"},
		{`prefix=\\\\server\share\npm`, ""},
		{`prefix=//server/share/npm`, ""},
		{`prefix=/g`, drive + "/g/etc/npmrc"},
		{`prefix=${AppData}\npm`, own + "/data/npm/etc/npmrc"},
	} {
		put(t, filepath.Join(home, ".npmrc"), tc.line+"\r\n")
		got := strings.Join(search.namedGlobals(own, map[string]string{"APPDATA": own + "/data"}), " ")
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.line, got, tc.want)
		}
	}
	// The environment goes before the file.
	for _, tc := range []struct{ name, value, want string }{
		{"npm_config_prefix", `C:\g`, "/C/g/etc/npmrc"},
		{"NPM_CONFIG_PREFIX", `/g`, drive + "/g/etc/npmrc"},
		{"npm_config_prefix", `~\g`, own + "/g/etc/npmrc"},
		{"NPM_CONFIG_PREFIX", `//server/share/g`, ""},
		{"NPM_CONFIG_GLOBALCONFIG", `C:\g\rc`, "/C/g/rc"},
		{"npm_config_globalconfig", `${APPDATA}/rc`, own + "/data/rc"},
		{"Prefix", `C:\g`, "/C/g/etc/npmrc"},
	} {
		put(t, filepath.Join(home, ".npmrc"), "fund=false\r\n")
		env := ourEnv(map[string]string{"APPDATA": filepath.Join(home, "data"), tc.name: tc.value})
		if got := strings.Join(search.namedGlobals(own, env), " "); got != tc.want {
			t.Errorf("%s=%s: %q, want %q", tc.name, tc.value, got, tc.want)
		}
	}
}

// A folder with a ; in its name would be two others to a program that sch starts, and
// every account could make the first.
func TestFolderThatSplits(t *testing.T) {
	dir := t.TempDir()
	put(t, filepath.Join(dir, "dev;v2", "x"), "")
	put(t, filepath.Join(dir, "dev", "x"), "")
	own := unix.FromNative(dir)
	if got, _ := filterTrustedDirs(system(t), trust.User(unix.Geteuid()), []string{own + "/dev;v2", own + "/dev"}); !slices.Equal(got, []string{own + "/dev"}) {
		t.Errorf("handed on: %q", got)
	}
}

// What sch cannot look at can be there all the same, but not everything is.
func TestUnseen(t *testing.T) {
	dir := t.TempDir()
	own := unix.FromNative(dir)
	put(t, filepath.Join(dir, "here"), "")
	for _, tc := range []struct {
		path string
		err  error
		want bool
	}{
		{own + "/here", nil, false},
		{own + "/here", unix.ENOENT, false},
		{own + "/here", unix.EACCES, true},
		{own + "/here", unix.ELOOP, true},
		{own + "/here", errors.New("too long"), true},
		{own + "/gone", unix.EACCES, false},
		{own + "/gone", errors.New("no file system"), false},
		{"/C/" + strings.Repeat("x", 300), errors.New("too long"), false},
		{"/C/what?", unix.EINVAL, false},
		{own + "/gone", unix.ENOTSUP, true},
		{`\\server\share`, errors.New("not a full path"), true},
	} {
		if got := Unseen(tc.path, tc.err); got != tc.want {
			t.Errorf("%s with %v: %v, want %v", tc.path, tc.err, got, tc.want)
		}
	}
}

// What a .cmd file starts from its own folder must not be open to others either.
func TestPartsOfStarter(t *testing.T) {
	const node = "@ECHO off\r\nSETLOCAL\r\nSET dp0=%~dp0\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n)\r\n\"%_prog%\"  \"%dp0%\\node_modules\\corepack\\dist\\pnpm.js\" %*\r\n"
	for _, tc := range []struct{ name, text, open string }{
		{"the script", node, `node_modules\corepack\dist\pnpm.js`},
		{"a folder above it", node, `node_modules`},
		{"node.exe", node, `node.exe`},
		{"npm.cmd", "SET \"NODE_EXE=%~dp0\\node.exe\"\r\nSET \"NPM_CLI_JS=%~dp0\\node_modules\\npm\\bin\\npm-cli.js\"\r\n", `node_modules\npm\bin\npm-cli.js`},
		{"no quotes", "@%~dp0tool.exe run /c x:y %*\r\n", `tool.exe`},
		{"both", "@\"%COMSPEC%\" /c %~dp0tool.exe \"a b\" %*\r\n", `tool.exe`},
		{"bundle.bat", "@\"%~dp0ruby.exe\" \"%~dpn0\" %*\r\n", `pnpm`},
		{"its name with an ending", "@node \"%~dpn0.js\" %*\r\n", `pnpm.js`},
		{"its name after the folder", "@node \"%~dp0%~n0.mjs\" %*\r\n", `pnpm.mjs`},
		{"its name after dp0", "@node \"%dp0%\\%~n0.cjs\" %*\r\n", `pnpm.cjs`},
		{"a space", "@\"%~dp0two words\\x.exe\" %*\r\n", `two words\x.exe`},
		{"a folder", "@set \"NODE_PATH=%~dp0lib\"\r\n", `lib\`},
		{"after remarks", "@rem C:\\not there\\npm.cmd\r\n :: C:\\nor there\\npm.cmd\r\n@\"%~dp0tool.exe\" %*\r\n", `tool.exe`},
		{"up", "@\"%~dp0\\..\\up\\x.js\" %*\r\n", `..\up\x.js`},
		{"a full path", "@\"FOLDER\\full\\x.cmd\" %*\r\n", `full\x.cmd`},
	} {
		dir := filepath.Join(t.TempDir(), "bin")
		put(t, filepath.Join(dir, "pnpm.cmd"), strings.ReplaceAll(tc.text, "FOLDER", dir))
		part := filepath.Join(dir, tc.open)
		switch {
		case tc.open == "node_modules":
			put(t, filepath.Join(part, `corepack\dist\pnpm.js`), "")
		case strings.HasSuffix(tc.open, `\`):
			if err := os.MkdirAll(part, 0o700); err != nil {
				t.Fatal(err)
			}
		default:
			put(t, part, "")
		}
		put(t, filepath.Join(dir, "other.js"), "")
		search := toolSearch{r: system(t), pol: trust.User(unix.Geteuid()), rootHost: "/"}
		pnpm := unix.FromNative(dir) + "/pnpm"
		grant(t, filepath.Join(dir, "other.js"), "*S-1-5-32-545:M") // CONTROL: not named
		if got := search.resolveUserExec(pnpm); got != pnpm+".cmd" {
			t.Errorf("%s: found %q", tc.name, got)
		}
		grant(t, part, "*S-1-5-32-545:M")
		if got := search.resolveUserExec(pnpm); got != "" {
			t.Errorf("%s: sch would start %s, of which others can change a part", tc.name, got)
		}
	}
}

func grant(t *testing.T, path, entry string) {
	t.Helper()
	if out, err := exec.Command("icacls", path, "/grant", entry).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func TestEnvBothWays(t *testing.T) {
	got := ourEnv(map[string]string{
		"=C:": `C:\Users\ann`, "": "x", "Path": `C:\Windows\system32;"C:\Program Files\nodejs\";;D:/tools;\\server\share;rel`,
		"UserProfile": `C:\Users\ann`, "npm_config_Prefix": `c:\npm`, "GoPath": `C:\go;D:\go`, "EMPTY": "", "PIP_INDEX_URL": "https://example.test/C:/x",
	})
	want := map[string]string{
		"PATH": `/C/Windows/system32:/C/Program Files/nodejs/.:/D/tools:\\server\share:rel`, "USERPROFILE": "/C/Users/ann",
		"npm_config_Prefix": "/C/npm", "GOPATH": "/C/go:/D/go", "EMPTY": "", "PIP_INDEX_URL": "https://example.test/C:/x",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	// Two spellings, as Git Bash can hand them down: always the same one counts.
	for range 20 {
		if got := ourEnv(map[string]string{"POETRY_A": "1", "poetry_a": "2", "Poetry_A": "3"}); len(got) != 1 || got["POETRY_A"] != "1" {
			t.Fatalf("two spellings: %q", got)
		}
	}
	// And the names are there as the session has them.
	t.Setenv("Sch_Test_Letters", `C:\x`)
	if got := SessionEnv()["Sch_Test_Letters"]; got != `C:\x` || UserEnv()["SCH_TEST_LETTERS"] != "/C/x" {
		t.Errorf("as the session has it: %q", got)
	}
	back := childEnv([]string{"PATH=/C/Windows/system32:/dev/null:/C/dev;v2", "HOME=/C/Users/ann", "COREPACK_HOME=/dev/null/x", "npm_config_userconfig=/dev/null", "A=/Cx/y", "B"})
	if want := []string{`PATH=C:\Windows\system32;NUL;NUL`, `HOME=C:\Users\ann`, `COREPACK_HOME=NUL\x`, "npm_config_userconfig=NUL", "A=/Cx/y", "B="}; !slices.Equal(back, want) {
		t.Errorf("got  %q\nwant %q", back, want)
	}
}

// A person's /c/Users is C:\c\Users to each program, and not sch's C:\Users.
func TestOneSlash(t *testing.T) {
	t.Chdir(`C:\Windows`)
	for v, want := range map[string]string{
		"/c/Users/ann": "/C/c/Users/ann", `\c\Users`: "/C/c/Users", "/": "/C", `\\server\share`: `\\server\share`, "//server/share": `\\server/share`, `/\server\share`: `\\server\share`,
		`\\?\C:\Users`: "/C/Users", "//?/c:/Users": "/C/Users", `\\.\C:\Users`: "/C/Users", `\\?\UNC\server\share`: `\\?\UNC\server\share`,
		"c:/Users": "/C/Users", "": "", "x/y": "x/y",
	} {
		if got := ourEnv(map[string]string{"HOME": v})["HOME"]; got != want {
			t.Errorf("%q is %q, want %q", v, got, want)
		}
	}
	if got := ourEnv(map[string]string{"HomePath": `\Users\ann`})["HOMEPATH"]; got != `\Users\ann` {
		t.Errorf("HOMEPATH is %q", got)
	}
	if got := ourEnv(map[string]string{"PATH": `/c/x;C:\y;C:z`})["PATH"]; got != "/C/c/x:/C/y:C?z" {
		t.Errorf("PATH is %q", got)
	}
	// An entry that a shell passes over has the mark, and no other.
	for v, want := range map[string]string{
		`C:\f.;C:\g\.;C:\h\;; ;"";C:/i;C:\j k`:                 "/C/f.:/C/g:/C/h:/C/i:/C/j k",
		`"C:\a"; C:\b;\\?\C:\c;//?/C:/d`:                       "/C/a/.:/C/b/.:/C/c/.:/C/d/.",
		"C:\\e ;C:\\e\\ ;\u00a0C:\\e;\vC:\\e":                  "/C/e/.:/C/e/.:/C/e/.:/C/e/.",
		`"C:\Users"\x;C:\"Users"\x;"C:\Users\"x;" C:\Users\x"`: "/C/Users/x/.:/C/Users/x/.:/C/Users/x/.:/C/Users/x/.",
		`"C:\x\s;t";C:\b`:                                      "/C/x/s;t/.:/C/x/s/.:t/.:/C/b",
		`C:\x\"s;t";C:\b`:                                      "/C/x/s;t/.:/C/x/s/.:t/.:/C/b",
		`C:\a";C:\b;C:\c`:                                      "/C/a/.:/C/b:/C/c",
		`"C:\p";C:\a";C:\b;C:\c`:                               "/C/p/.:/C/a/.:/C/b:/C/c",
		`C:\a";C:\b";C:\c`:                                     "/C/a/.:/C/b/.:/C/c",
		`"C:\a;C:\b";C:\c`:                                     "/C/a/.:/C/b/.:/C/c",
		`C:\x::$INDEX_ALLOCATION;\??\C:\y`:                     "C/x??$INDEX_ALLOCATION:C/??/C?/y",
	} {
		if got := ourEnv(map[string]string{"PATH": v})["PATH"]; got != want {
			t.Errorf("PATH %q is %q, want %q", v, got, want)
		}
	}
	if got := absPathEntries("/C/a/.:/C/b"); !slices.Equal(got, []string{"/C/a", "/C/b"}) {
		t.Errorf("the folders are %q", got)
	}
}

func TestToolText(t *testing.T) {
	if got, want := toolText("C:\\Users\\ann\\.npmrc\r\nprefix = C:\\npm\r\n"), "/C/Users/ann/.npmrc\nprefix = C:\\npm\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func put(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return unix.FromNative(path)
}

func system(t *testing.T) *trust.Resolver {
	t.Helper()
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// The quoted signs of a pattern of sch stay signs, and a backslash in a found path
// is a slash again.
func TestHostGlob(t *testing.T) {
	dir := t.TempDir()
	in := unix.FromNative(dir)
	for _, name := range []string{`a[1]\python3.12\x`, `a1\python3.12\x`, `b\python3.9\x`} {
		put(t, filepath.Join(dir, name), "")
	}
	for pattern, want := range map[string][]string{
		in + `/a\[1]/python3*`: {in + "/a[1]/python3.12"},
		in + "/*/python3.?":    {in + "/b/python3.9"},
		in + "/a[1]/python3*":  {in + "/a1/python3.12"},
		in + "/none/*":         nil,
		"/etc/*":               nil,
	} {
		if got, err := hostGlob(pattern); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q %v, want %q", pattern, got, err, want)
		}
	}
}

func TestProgramNames(t *testing.T) {
	for p, want := range map[string][]string{
		"/C/x/npm": {"/C/x/npm.com", "/C/x/npm.exe", "/C/x/npm.bat", "/C/x/npm.cmd"}, "/C/x/npm.CMD": {"/C/x/npm.CMD"},
		"/C/x/python3.14": {"/C/x/python3.14.com", "/C/x/python3.14.exe", "/C/x/python3.14.bat", "/C/x/python3.14.cmd"},
	} {
		if got := programFiles(p); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
	for p, want := range map[string]string{"/C/x/Npm.CMD": "npm", "/C/x/npm": "npm", "/C/x/python3.14": "python3.14", "/C/x/a.b.exe": "a.b", "/C/x/tool.ps1": "tool.ps1"} {
		if got := programName(p); got != want {
			t.Errorf("%s: %q, want %q", p, got, want)
		}
	}
}

func TestPlaces(t *testing.T) {
	const home = "/C/Users/no body"
	if got, want := PlacesOf(home, nil), (Places{
		Pnpm: home + "/AppData/Local/pnpm/config", UV: home + "/AppData/Roaming/uv", Go: home + "/AppData/Roaming/go", Composer: home + "/AppData/Roaming/Composer",
		NuGet: home + "/AppData/Roaming/NuGet", Pip: home + "/AppData/Roaming/pip", Poetry: home + "/AppData/Roaming/pypoetry",
	}); !samePlaces(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	got := PlacesOf(home, map[string]string{"APPDATA": "/D/r", "LOCALAPPDATA": `\\server\l`, "HOME": home, "CARGO_HOME": `\\server\c`, "GRADLE_USER_HOME": "/D/g", "XDG_CONFIG_HOME": "x", "COMPOSER_HOME": ""})
	if want := (Places{UV: "/D/r/uv", Go: "/D/r/go", Composer: "/D/r/Composer", NuGet: "/D/r/NuGet", Pip: "/D/r/pip", Poetry: "/D/r/pypoetry", Far: []string{"CARGO_HOME", "XDG_CONFIG_HOME"}}); !samePlaces(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := PlacesOf(home, map[string]string{"HOME": "/Z/ann"}); got.Home != "/Z/ann" || got.Far != nil {
		t.Errorf("another HOME: %+v", got)
	}
}

func samePlaces(a, b Places) bool {
	far := slices.Equal(a.Far, b.Far)
	a.Far, b.Far = nil, nil
	return far && a.Pnpm == b.Pnpm && a.UV == b.UV && a.Go == b.Go && a.Composer == b.Composer && a.NuGet == b.NuGet && a.Pip == b.Pip && a.Poetry == b.Poetry && a.Home == b.Home
}

// The folders of Windows and of the programs for all accounts are the system's.
// One that only administrators can change is not, elsewhere: it can hold a project.
func TestSystemDir(t *testing.T) {
	r := system(t)
	for dir, want := range map[string]bool{
		systemFolder(): true, filepath.ToSlash(filepath.Dir(systemFolder())): true, programFolder(): true, programFolder() + "/Common Files": true,
		programData(): false, unix.FromNative(t.TempDir()): false, "/C": false, "/C/sch-none": false,
	} {
		if got := SystemDir(r, dir); got != want {
			t.Errorf("%s: %v, want %v", dir, got, want)
		}
	}
}

// npm, pnpm and cargo look above the link through which a folder was entered, and
// not above the folder itself.
func TestProjectBehindLink(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir()) // without short names
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, `real\project\sub\x`), "")
	way := put(t, filepath.Join(dir, `way\.npmrc`), "x=y")
	put(t, filepath.Join(dir, `real\.npmrc`), "x=y")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, `way\link`), filepath.Join(dir, `real\project`)).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	in := unix.FromNative(dir)
	p := NewProjectPaths(system(t), "/C/Users/no body", in+"/way/link/sub")
	if want := in + "/real/project/sub"; p.WorkDir != want {
		t.Errorf("the folder is %s, want %s", p.WorkDir, want)
	}
	var got []string
	for _, f := range p.SettingsFiles(context.Background()) {
		if strings.HasPrefix(f.Path, in) {
			got = append(got, f.Path)
		}
	}
	if !slices.Equal(got, []string{way}) {
		t.Errorf("settings %q, want %q", got, way)
	}
	for _, d := range []string{in + "/way/link/sub/bin", in + "/real/project/sub/bin"} {
		if err := os.MkdirAll(unix.Native(d), 0o700); err != nil {
			t.Fatal(err)
		}
		if !p.Contains(d) {
			t.Errorf("%s is no folder of the project", d)
		}
	}
}

// The home folder has other names too, and its settings are no project's in any.
func TestHomeByOtherNames(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, project := filepath.Join(dir, "Home"), filepath.Join(dir, `Home\src\project`)
	put(t, filepath.Join(home, ".npmrc"), "x=y")
	own := put(t, filepath.Join(project, ".npmrc"), "x=y")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, "link"), home).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	for _, typed := range []string{project, strings.ToLower(project), strings.ToUpper(project), filepath.Join(dir, `link\src\project`)} {
		n := 0
		for _, f := range NewProjectPaths(system(t), unix.FromNative(home), unix.FromNative(typed)).SettingsFiles(context.Background()) {
			switch p := unix.Native(f.Path); {
			case strings.EqualFold(p, filepath.Join(typed, ".npmrc")):
				n++
			case strings.EqualFold(filepath.Base(p), ".npmrc") && strings.HasPrefix(strings.ToLower(p), strings.ToLower(dir)):
				t.Errorf("from %s, %s is a project's", typed, p)
			}
		}
		if n != 1 {
			t.Errorf("from %s, %s is not found", typed, own)
		}
	}
}

func TestComposerArchive(t *testing.T) {
	dir := t.TempDir()
	r := system(t)
	in := unix.FromNative(dir)
	if got := composerArchive(r, in+"/composer"); got != in+"/composer" {
		t.Errorf("without a program: %s", got)
	}
	put(t, filepath.Join(dir, "composer.bat"), "@php \"%~dp0composer.phar\" %*\r\n")
	if got := composerArchive(r, in+"/composer"); got != in+"/composer.phar" {
		t.Errorf("composer.bat starts %s", got)
	}
	put(t, filepath.Join(dir, "composer.exe"), "MZ")
	if got := composerArchive(r, in+"/composer"); got != in+"/composer.exe" {
		t.Errorf("composer.exe goes first, got %s", got)
	}
}

// A program that takes too long ends with all that it started.
func TestProgramThatTakesLong(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "mark")
	put(t, filepath.Join(dir, "late.cmd"), "@%SYSTEMROOT%\\System32\\ping.exe -n 12 127.0.0.1 > nul\r\n@echo late> \""+mark+"\"\r\n")
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	err := runProgram(ctx, []string{put(t, filepath.Join(dir, "tool.cmd"), "@%COMSPEC% /c \"%~dp0late.cmd\"\r\n")}, systemEnv(unix.FromNative(dir)), &out)
	if err == nil || time.Since(start) > 9*time.Second {
		t.Errorf("it ended after %v with %v", time.Since(start), err)
	}
	time.Sleep(12*time.Second - time.Since(start))
	if _, err := os.Stat(mark); err == nil {
		t.Error("it went on to work")
	}
	short := put(t, filepath.Join(dir, "short.cmd"), "@echo %PATHEXT% %CD% %APPDATA% %1\r\n")
	if err := runProgram(context.Background(), []string{short, "--x=/C/a"}, systemEnv("/C/Users/ann"), &out); err != nil || !strings.HasPrefix(strings.ToLower(out.String()), strings.ToLower(`.COM;.EXE;.BAT;.CMD `+unix.Native(systemFolder())+` C:\Users\ann\AppData\Roaming --x`)) {
		t.Errorf("a short one: %v %q", err, out.String())
	}
}

// The program that sch judged is the one that starts, whichever of these signs its folder has.
func TestStartsTheFileItself(t *testing.T) {
	for _, folder := range []string{"a;b", "a&b", "a,b", "a=b", "a^b", "a(b", "a)b", "a!b", "a'b", "a@b", "a+b", "a~b", "a[b", "a{b", "a b", "a&b c", "a @b", "a^b c", "a (x86)", "a b;c", "\u00e4 \u6f22"} {
		dir := t.TempDir()
		for _, other := range []string{"a.cmd", "a b.cmd", folder + ".cmd"} {
			put(t, filepath.Join(dir, other), "@echo another\r\n")
		}
		for _, name := range []string{"t.cmd", "t u.bat"} {
			tool := put(t, filepath.Join(dir, folder, name), "@echo %*\r\n")
			for _, args := range [][]string{{"--version"}, {"config", "--x=/C/" + folder}} {
				var out strings.Builder
				err := runProgram(context.Background(), append([]string{tool}, args...), systemEnv("/C/Users/ann"), &out)
				got := strings.ReplaceAll(strings.TrimSpace(out.String()), `"`, "")
				if want := strings.ReplaceAll(strings.Join(args, " "), "/C/", `C:\`); err != nil || got != want && folder != "\u00e4 \u6f22" || !strings.HasPrefix(got, args[0]) {
					t.Errorf("%s in %s: %q, want %q: %v", name, folder, got, want, err)
				}
			}
		}
	}
	for _, args := range [][]string{{`C:\Program Files\nodejs\npm.cmd`, "config", "get", "prefix"}, {"C:\\Users\\J\u00f6rg\\npm.CMD", "--version"}, {`C:\a;b\node.exe`, "a&b"}} {
		if got := batchLine(args); got != "" {
			t.Errorf("%q is written %q", args, got)
		}
	}
}
