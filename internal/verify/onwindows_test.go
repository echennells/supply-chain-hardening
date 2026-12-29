//go:build windows

package verify

import (
	"os"
	"strings"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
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
	}
	c, _ := windowsRun(t, usual)
	for name, v := range usual {
		if !c.vouchedOnWindows(name, v) {
			t.Errorf("%s=%s lowers a grade", name, v)
		}
	}
	for name, v := range map[string]string{
		"APPDATA": "/D/x", "LOCALAPPDATA": "/D/x", "USERPROFILE": "/D/x", "HOMEPATH": `\x`, "PATHEXT": ".JS;.COM;.EXE;.BAT;.CMD",
		"COMSPEC": "/C/x/cmd.exe", "SYSTEMROOT": "/D/Windows", "NODE_OPTIONS": "--require x", "PYTHONUTF8": "x",
	} {
		c.env = map[string]string{name: v, "HOMEDRIVE": "C:"}
		if c.vouchedOnWindows(name, v) {
			t.Errorf("%s=%s lowers no grade", name, v)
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
