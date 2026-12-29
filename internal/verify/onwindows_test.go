//go:build windows

package verify

import (
	"encoding/json"
	"os"
	"os/exec"
	"path"
	"strings"
	"testing"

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
	} {
		rep, _ := d631Run(t, d631Setup{tools: tools, files: map[string]string{"/home/u/.cargo/config.toml": good}, prep: tc.prep, workDir: tc.dir})
		r := findRow(t, rep, "cargo publish-age gate")
		if found := strings.Contains(r.Detail, "is a file that other accounts can change"); found != (tc.want != "") || !strings.Contains(r.Detail, tc.want) || found && r.Status != StatusGAP {
			t.Errorf("%s: %+v, want %q", tc.name, r, tc.want)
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
