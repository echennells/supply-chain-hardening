//go:build windows

package verify

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/render"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func windowsRun(t *testing.T, env map[string]string) (*runCtx, string) {
	t.Helper()
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	return &runCtx{opts: Options{Home: "/C/Users/ann", Resolver: r, Policy: trust.User(unix.Self)}, env: env}, unix.FromNative(t.TempDir())
}

func put(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.WriteFile(unix.Native(path), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStartersOnWindows(t *testing.T) {
	c, dir := windowsRun(t, nil)
	npm := "@ECHO off\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n)\r\n\"%_prog%\" \"%dp0%\\node_modules\\npm\\bin\\npm-cli.js\" %*\r\n"
	for _, tc := range []struct{ name, text, want string }{
		{"npm.cmd", npm, "node"},
		{"composer.bat", "@echo OFF\r\nphp \"%~dp0composer.phar\" %*\r\n", "php"},
		{"mvn.cmd", "@REM The nodes of a build\r\nset x=1\r\n", ""},
		{"uv.exe", "node", ""},
	} {
		if got := c.batchProgram(dir+"/"+tc.name, tc.text); got != tc.want {
			t.Errorf("%s starts %q, want %q", tc.name, got, tc.want)
		}
	}
	put(t, dir+"/node.exe", "MZ")
	if got := c.batchProgram(dir+"/npm.cmd", npm); got != "" {
		t.Errorf("a node.exe beside npm.cmd goes first, got %q", got)
	}
	corepack := `"%_prog%"  "%dp0%\node_modules\corepack\dist\yarn.js" %*`
	for text, want := range map[string]bool{corepack: true, strings.ReplaceAll(corepack, `\`, "/"): true, npm: false, `"C:\corepack\yarn.js"`: false} {
		if got := isCorepack(trust.Peeked{Path: dir + "/yarn.cmd", Head: []byte(text)}); got != want {
			t.Errorf("Corepack in %q: %v", text, got)
		}
	}
}

// A folder on PATH that one shell takes and another passes over (probe.OneShell).
func TestPathOfOneShell(t *testing.T) {
	c, dir := windowsRun(t, nil)
	c.projects = probe.NewProjectPaths(c.opts.Resolver, c.opts.Home, "/C/none")
	for _, d := range []string{"a", "b", "none"} {
		if err := os.Mkdir(unix.Native(dir+"/"+d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	put(t, dir+"/a/npm.cmd", "@rem a\r\n")
	put(t, dir+"/b/npm.cmd", "@rem b\r\n")
	if err := os.Link(unix.Native(dir+"/a/npm.cmd"), unix.Native(dir+"/none/pnpm.cmd")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		gap  bool
	}{
		{"a/.:b", true}, {"b/.:a", true}, {"none/.:a/.:b", true}, {"a/.:a/.:b", true}, {"a/.:a/.:a/.:none:b", true}, {"a/.:a:b", false},
		{"a:b/.", false}, {"a:b", false}, {"a/.", false}, {"a/.:none", false}, {"a/.:a", false},
	} {
		c.env, c.pathEntries, c.rootHost = map[string]string{"PATH": dir + "/" + strings.ReplaceAll(tc.path, ":", ":"+dir+"/")}, nil, "/"
		c.readSessionPath()
		virt, _, where := c.sessionCopy("npm")
		if tc.gap != (strings.Contains(where, "passes over the first folder") && virt == "") || !tc.gap && virt == "" {
			t.Errorf("%s: %q, %q", tc.path, virt, where)
		}
	}
	// A program that npm starts can be the one of a clone in the next folder.
	for _, d := range []string{"clone/.git", "clone/bin", "dev;v2"} {
		if err := os.MkdirAll(unix.Native(dir+"/"+d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	put(t, dir+"/a/git.exe", "MZ a")
	put(t, dir+"/clone/bin/git.exe", "MZ c")
	for path, want := range map[string]bool{"a:clone/bin": true, "a/.:clone/bin": false, "a/.:b/.:clone/bin": false, "a/.:a:clone/bin": true, "clone/bin:a": false} {
		c.env, c.pathEntries, c.cwdPath = map[string]string{"PATH": dir + "/" + strings.ReplaceAll(path, ":", ":"+dir+"/")}, nil, false
		c.readSessionPath()
		if got := c.pathVouched(); got != want {
			t.Errorf("git in %s: vouched for is %v, want %v", path, got, want)
		}
	}
	// So can it be behind the folder you are in, where only the Command Prompt looks.
	old := c.opts.WorkDir
	c.opts.WorkDir = dir + "/a"
	for path, want := range map[string]bool{"clone/bin:a": false, "a:clone/bin": true, "a/.:clone/bin": false} {
		c.env, c.pathEntries, c.cwdPath = map[string]string{"PATH": dir + "/" + strings.ReplaceAll(path, ":", ":"+dir+"/")}, nil, false
		c.readSessionPath()
		if got := c.pathVouched(); got != want {
			t.Errorf("git in %s, from its folder: vouched for is %v, want %v", path, got, want)
		}
	}
	c.opts.WorkDir = old
	// Nor does a program of sch get a folder that would be two others.
	if got := c.childPath([]string{dir + "/dev;v2", dir + "/a"}, nil, nil); len(got) != 1 || !strings.HasSuffix(got[0], "/a") || !c.omittedChildDirs[dir+"/dev;v2"] {
		t.Errorf("handed on: %q", got)
	}
	// pip alone in such folders, beside the Python that was asked.
	put(t, dir+"/a/pip.exe", "MZ a")
	put(t, dir+"/b/pip.exe", "MZ b")
	version := policy.MustVersion("26.3.1")
	for path, want := range map[string]string{"a/.:a/.:b": StatusGAP, "a/.:b": StatusGAP, "a/.:none": StatusWEAK, "a:b/.": StatusWEAK} {
		c.env, c.pathEntries, c.report, c.pipVer = map[string]string{"PATH": dir + "/" + strings.ReplaceAll(path, ":", ":"+dir+"/")}, nil, &Report{}, version
		c.report.add(StatusOK, EvidencePresent, pipRows[0], "", rowMeta{class: ClassConfig})
		c.readSessionPath()
		c.limitOtherPips("python -m pip", "/C/Python/python.exe", "")
		if got := c.report.Rows[0]; got.Status != want {
			t.Errorf("pip in %s: %s %s, want %s", path, got.Status, got.Detail, want)
		}
	}
}

func TestLauncherPython(t *testing.T) {
	c, dir := windowsRun(t, nil)
	const zip = "\nPK\x03\x04rest"
	for _, tc := range []struct{ name, text, want string }{
		// The small form of these letters has another length.
		{"long.exe", "#!C:\\Users\\\u0130pek\\python.exe" + zip, "/C/Users/\u0130pek/python.exe"},
		{"short.exe", "#!C:\\Users\\\u212Aim\\python.exe -E" + zip, "/C/Users/\u212Aim/python.exe"},
		{"bytes.exe", "#!C:\\\xff\xff.exe" + zip, ""},
		{"pip.exe", "MZ stub #! no\n#!C:\\Users\\ann\\venv\\Scripts\\python.exe\r" + zip, "/C/Users/ann/venv/Scripts/python.exe"},
		{"space.exe", "MZ#!\"C:\\Program Files\\Python314\\python.exe\"\r" + zip, "/C/Program Files/Python314/python.exe"},
		{"isolated.exe", "MZ#!C:\\p\\python.exe -I" + zip, "/C/p/python.exe"},
		{"relative.exe", "MZ#!python.exe" + zip, ""},
		{"slashes.exe", "MZ#!/C/p/python.exe" + zip, ""},
		{"none.exe", "MZ" + zip, ""},
		{"nozip.exe", "MZ#!C:\\p\\python.exe", ""},
	} {
		if got := c.launcherPython(put(t, dir+"/"+tc.name, tc.text)); got != tc.want {
			t.Errorf("%s starts %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWindowsVariables(t *testing.T) {
	usual := map[string]string{
		"USERPROFILE": "/C/users/ANN", "APPDATA": "/C/Users/ann/AppData/Roaming", "LOCALAPPDATA": "/C/Users/ann/AppData/Local",
		"HOMEDRIVE": "C:", "HOMEPATH": `\Users\ann`, "PATHEXT": ".COM;.EXE;.BAT;.CMD;.VBS", "COMPUTERNAME": "x", "HOME": "/C/Users/ann",
		"TEMP": "/C/Users/ann/AppData/Local/Temp", "TMP": "/C/users/ANN/AppData/Local/Temp",
	}
	c, _ := windowsRun(t, usual)
	for name, v := range usual {
		if !c.vouchedOnWindows(name, v) {
			t.Errorf("%s=%s lowers a grade", name, v)
		}
	}
	for name, v := range map[string]string{
		"APPDATA": "/D/x", "LOCALAPPDATA": "/D/x", "USERPROFILE": "/D/x", "HOMEPATH": `\x`, "PATHEXT": ".JS;.COM;.EXE;.BAT;.CMD",
		"COMSPEC": "/C/x/cmd.exe", "SYSTEMROOT": "/D/Windows", "NODE_OPTIONS": "--require x", "PYTHONUTF8": "x", "TEMP": "/C/Temp", "TMP": "/D/x",
	} {
		c.env = map[string]string{name: v, "HOMEDRIVE": "C:"}
		if c.vouchedOnWindows(name, v) {
			t.Errorf("%s=%s lowers no grade", name, v)
		}
	}
}

// Every account can add files at the top of a drive, where Cargo and Maven look.
func TestTopOfDrive(t *testing.T) {
	open := func(list ...string) func(*testfs.Tree) {
		return func(tr *testfs.Tree) {
			for _, p := range list {
				tr.Dirs(path.Dir(path.Dir(p)))
				tr.Dir(path.Dir(p), testfs.UID, 0, 0o755)
				tr.File(p, "", testfs.UID, 0, 0o666)
			}
		}
	}
	const good = "[registry]\nglobal-min-publish-age = \"48 hours\"\n"
	tools := map[string]map[string]string{"cargo": {"--version": "cargo 1.100.0\n"}}
	for _, tc := range []struct {
		name string
		prep func(*testfs.Tree)
		dir  string // where verify runs
		want string
	}{
		{"nobody's", nil, "/work/ws", ""},
		{"the drive of the home folder", open("/home/.cargo/config.toml"), "/work/ws", `/home/.cargo/config.toml is a file that other accounts can change`},
		{"the drive of the project", open("/work/.cargo/config"), "/work/ws", `/work/.cargo/config is a file that other accounts can change`},
		{"another drive", open("/opt/.cargo/config"), "/work/ws", ""},
		{"no folder known", nil, "-", ""},
		{"the drive of a link to the project", func(tr *testfs.Tree) {
			open("/opt/.cargo/config")(tr)
			tr.Link("/opt/in", "/work/ws", testfs.UID, 0)
		}, "/opt/in", `/opt/.cargo/config is a file that other accounts can change`},
	} {
		rep, _ := d631Run(t, d631Setup{tools: tools, files: map[string]string{"/home/u/.cargo/config.toml": good}, prep: tc.prep, workDir: tc.dir})
		r := findRow(t, rep, "cargo publish-age gate")
		if found := strings.Contains(r.Detail, "is a file that other accounts can change"); found != (tc.want != "") || !strings.Contains(r.Detail, tc.want) || found && r.Status != StatusGAP {
			t.Errorf("%s: %+v, want %q", tc.name, r, tc.want)
		}
	}
}

// The tools and Corepack look for the version that a project asks for above the
// link through which its folder was entered, and not above the folder itself.
func TestPinBehindLink(t *testing.T) {
	c, _ := windowsRun(t, nil)
	long, err := filepath.EvalSymlinks(t.TempDir()) // without short names
	if err != nil {
		t.Fatal(err)
	}
	dir := unix.FromNative(long)
	for _, d := range []string{"way", "real/project/sub"} {
		if err := os.MkdirAll(unix.Native(dir+"/"+d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", unix.Native(dir+"/way/link"), unix.Native(dir+"/real/project")).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	for place, v := range map[string]struct{ pnpm, yarn string }{"way": {"9.15.9", "4.9.4"}, "real": {"10.34.10", "4.12.0"}} {
		put(t, dir+"/"+place+"/package.json", `{"packageManager":"pnpm@`+v.pnpm+`"}`)
		put(t, dir+"/"+place+"/.yarnrc.yml", "yarnPath: .yarn/releases/yarn-"+v.yarn+".cjs\n")
	}
	for in, want := range map[string]struct{ place, pnpm, yarn string }{
		"way/link/sub": {"way", "9.15.9", "4.9.4"}, "real/project/sub": {"real", "10.34.10", "4.12.0"},
	} {
		c.projects = probe.NewProjectPaths(c.opts.Resolver, c.opts.Home, dir+"/"+in)
		for _, q := range []struct {
			tool, want, file string
			ask              func() (string, string, error)
		}{
			{"pnpm", want.pnpm, "package.json", func() (string, string, error) { return c.pnpmAsked(policy.MustVersion("11.29.1")) }},
			{"Corepack", want.pnpm, "package.json", func() (string, string, error) { return c.corepackAsked("pnpm") }},
			{"Yarn", want.yarn, ".yarnrc.yml", c.yarnPathAsked},
		} {
			if text, file, err := q.ask(); err != nil || text != q.want || !strings.EqualFold(file, dir+"/"+want.place+"/"+q.file) {
				t.Errorf("%s in %s: %q from %s (%v), want %s from %s", q.tool, in, text, file, err, q.want, want.place)
			}
		}
	}
}

// Settings in the home folder say nothing where the tool reads those on a share.
func TestToolFolderOnShare(t *testing.T) {
	const gate = "gradle HTTPS-only repos"
	s := d631Setup{tools: map[string]map[string]string{"gradle": {}}, files: map[string]string{
		"/home/u/.gradle/init.d/supply-chain-security.gradle": string(defaultFile(t, render.GradleInit)),
	}}
	for value, want := range map[string]string{"": StatusWEAK, `\\server\ann\gradle`: StatusGAP} {
		s.env = map[string]string{"GRADLE_USER_HOME": value}
		r, _ := d631Run(t, s)
		if row := findRow(t, r, gate); row.Status != want || strings.Contains(row.Detail, "GRADLE_USER_HOME is no folder on a drive") != (want == StatusGAP) {
			t.Errorf("GRADLE_USER_HOME=%s: %+v", value, row)
		}
	}
}

// git looks in HOMEDRIVE and HOMEPATH before USERPROFILE, and a company often
// sets them to a drive of its own.
func TestHomeDriveOfCompany(t *testing.T) {
	c, dir := windowsRun(t, nil)
	c.projects = probe.NewProjectPaths(c.opts.Resolver, c.opts.Home, "/C/none")
	away := ""
	for l := 'D'; l <= 'Z'; l++ {
		if _, err := os.Stat(string(l) + `:\`); err != nil {
			away = string(l) + ":"
			break
		}
	}
	for _, name := range []string{"own", "project/.git", "shared"} {
		if err := os.MkdirAll(unix.Native(dir+"/"+name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("icacls", unix.Native(dir+"/shared"), "/grant", "*S-1-5-32-545:(OI)(CI)M").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v\n%s", err, out)
	}
	drive, path := dir[1:2]+":", strings.ReplaceAll(dir[2:], "/", `\`)
	for _, tc := range []struct {
		drive, path string
		want        bool
	}{
		{drive, path + `\own`, true}, {strings.ToLower(drive), path + `\own\`, true}, {away, `\ann`, true}, {away, `\`, true},
		{drive, path + `\shared`, false}, {drive, path + `\project`, false}, {drive, `\sch-none`, false}, {"", path, false}, {"::", path, false}, {`\\`, `server\x`, false},
	} {
		c.env = map[string]string{"HOMEDRIVE": tc.drive, "HOMEPATH": tc.path}
		for _, name := range []string{"HOMEDRIVE", "HOMEPATH"} {
			if got := c.vouchedOnWindows(name, c.env[name]); got != tc.want {
				t.Errorf("%s with HOMEDRIVE=%s HOMEPATH=%s: vouched %v, want %v", name, tc.drive, tc.path, got, tc.want)
			}
		}
	}
}

// A drive at which this account may not look is there, and not away: git would
// read what lies on it.
func TestHomeDriveNotShown(t *testing.T) {
	tr := testfs.New(t)
	tr.Dir("/Q", 0, 0, 0o700)
	if out, err := exec.Command("icacls", tr.Path("/Q"), "/remove:g", "*S-1-5-32-544").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v\n%s", err, out)
	}
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, err := r.Look("/Q"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("CONTROL: the drive can be looked at: %v", err)
	}
	c := &runCtx{opts: Options{Home: "/C/Users/ann", Resolver: r, Policy: trust.User(unix.Self)}}
	c.projects = probe.NewProjectPaths(r, c.opts.Home, "/C/none")
	for drive, want := range map[string]bool{"Q:": false, "R:": true} { // no drive R
		for _, path := range []string{`\`, `\ann`} {
			c.env = map[string]string{"HOMEDRIVE": drive, "HOMEPATH": path}
			if got := c.vouchedOnWindows("HOMEDRIVE", drive); got != want {
				t.Errorf("HOMEDRIVE=%s HOMEPATH=%s: vouched %v, want %v", drive, path, got, want)
			}
		}
	}
}

func TestManagerHome(t *testing.T) {
	for rel, want := range map[string]string{".volta": "AppData/Local/Volta", ".volta/bin": "AppData/Local/Volta/bin", ".pyenv": ".pyenv/pyenv-win", ".asdf": ".asdf"} {
		if got := managerHome(rel); got != want {
			t.Errorf("%s is %s, want %s", rel, got, want)
		}
	}
}

// Windows PowerShell 5.1 takes other letters for those of an old code page.
func TestJSONInASCII(t *testing.T) {
	const path = `C:\Users\Jörg 😀 Łukasz`
	var out strings.Builder
	if err := FormatJSON(&out, Report{ProjectFiles: []probe.ProjectFile{{Path: unix.FromNative(path)}}}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsFunc(out.String(), func(r rune) bool { return r >= 0x7f }) {
		t.Errorf("not in ASCII: %s", out.String())
	}
	var back struct {
		Files []struct{ Path string } `json:"project_files"`
	}
	if err := json.Unmarshal([]byte(out.String()), &back); err != nil || len(back.Files) != 1 || back.Files[0].Path != path {
		t.Errorf("read back: %+v %v", back, err)
	}
}
