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
	back := childEnv([]string{"PATH=/C/Windows/system32:/dev/null", "HOME=/C/Users/ann", "COREPACK_HOME=/dev/null/x", "npm_config_userconfig=/dev/null", "A=/Cx/y", "B"})
	if want := []string{`PATH=C:\Windows\system32;NUL`, `HOME=C:\Users\ann`, `COREPACK_HOME=NUL\x`, "npm_config_userconfig=NUL", "A=/Cx/y", "B="}; !slices.Equal(back, want) {
		t.Errorf("got  %q\nwant %q", back, want)
	}
}

func TestToolText(t *testing.T) {
	if got, want := toolText("C:\\Users\\ann\\.npmrc\r\nprefix = C:\\npm\r\n"), "/C/Users/ann/.npmrc\nprefix = C:\\npm\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
