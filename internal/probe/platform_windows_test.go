package probe

import (
	"maps"
	"slices"
	"testing"
)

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
