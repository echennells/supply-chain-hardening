package probe

import (
	"maps"
	"os"
	"os/exec"
	"slices"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Others may add files to a folder that is made in C:\ProgramData, or on a second
// drive, and change none. npm.cmd starts the node.exe that lies beside it.
func TestProgramBesideFilesOfOthers(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+`\npm.cmd`, []byte("@echo 1.2.3\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := trust.System()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	search := toolSearch{r: r, pol: trust.User(unix.Geteuid()), rootHost: "/"}
	npm := unix.FromNative(dir) + "/npm"
	if got := search.resolveUserExec(npm); got != npm+".cmd" {
		t.Fatalf("found %q", got)
	}
	if out, err := exec.Command("icacls", dir, "/grant", "*S-1-5-32-545:(CI)(WD,AD)").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := search.resolveUserExec(npm); got != "" {
		t.Errorf("sch would start %s, where others can put files", got)
	}
}

func TestEnvBothWays(t *testing.T) {
	got := ourEnv(map[string]string{
		"=C:": `C:\Users\ann`, "": "x", "Path": `C:\Windows\system32;"C:\Program Files\nodejs\";;D:/tools;\\server\share;rel`,
		"UserProfile": `C:\Users\ann`, "npm_config_Prefix": `c:\npm`, "GoPath": `C:\go;D:\go`, "EMPTY": "", "PIP_INDEX_URL": "https://example.test/C:/x",
	})
	want := map[string]string{
		"PATH": `/C/Windows/system32:/C/Program Files/nodejs:/D/tools:\\server\share:rel`, "USERPROFILE": "/C/Users/ann",
		"npm_config_Prefix": "/C/npm", "GOPATH": "/C/go:/D/go", "EMPTY": "", "PIP_INDEX_URL": "https://example.test/C:/x",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	back := childEnv([]string{"PATH=/C/Windows/system32:/dev/null", "HOME=/C/Users/ann", "COREPACK_HOME=/dev/null/x", "npm_config_userconfig=/dev/null", "A=/Cx/y", "B"})
	if want := []string{`PATH=C:\Windows\system32;NUL`, `HOME=C:\Users\ann`, `COREPACK_HOME=NUL\x`, "npm_config_userconfig=NUL", "A=/Cx/y", "B="}; !slices.Equal(back, want) {
		t.Errorf("got  %q\nwant %q", back, want)
	}
}

// A person's /c/Users is C:\c\Users to each program, and not sch's C:\Users.
func TestOneSlash(t *testing.T) {
	t.Chdir(`C:\Windows`)
	for v, want := range map[string]string{
		"/c/Users/ann": "/C/c/Users/ann", `\c\Users`: "/C/c/Users", "/": "/C", `\\server\share`: `\\server\share`, "//server/share": "//server/share",
		"c:/Users": "/C/Users", "": "", "x/y": "x/y",
	} {
		if got := ourEnv(map[string]string{"HOME": v})["HOME"]; got != want {
			t.Errorf("%q is %q, want %q", v, got, want)
		}
	}
	if got := ourEnv(map[string]string{"HomePath": `\Users\ann`})["HOMEPATH"]; got != `\Users\ann` {
		t.Errorf("HOMEPATH is %q", got)
	}
	if got := ourEnv(map[string]string{"PATH": `/c/x;C:\y`})["PATH"]; got != "/C/c/x:/C/y" {
		t.Errorf("PATH is %q", got)
	}
}

func TestToolText(t *testing.T) {
	if got, want := toolText("C:\\Users\\ann\\.npmrc\r\nprefix = C:\\npm\r\n"), "/C/Users/ann/.npmrc\nprefix = C:\\npm\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
