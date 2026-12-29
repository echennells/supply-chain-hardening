//go:build windows

package verify

import (
	"bytes"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// Any program file: the Python that sch reads from it is a full path that the file
// itself names, and the one that pip's own launchers start.
func FuzzLauncherPython(f *testing.F) {
	const zip = "\nPK\x03\x04rest"
	f.Add([]byte("MZ stub #! no\n#!C:\\Users\\ann\\venv\\Scripts\\python.exe\r"+zip), false)
	f.Add([]byte("#!\"C:\\Program Files\\Python\\python.exe\" -E"+zip), false)
	f.Add([]byte("#!C:\\a\\..\\..\\b\\python.exe"+zip), false)
	f.Add([]byte("#!python.exe"+zip+"#!C:\\x\\python.exe"+zip), false)
	f.Add([]byte("C:\\Python\\python.exe\r\n"), true)
	f.Add([]byte("\\\\server\\share\\python.exe"), true)
	f.Add([]byte("/"), true)
	f.Fuzz(func(t *testing.T, data []byte, target bool) {
		var py string
		if target {
			c, dir := windowsRun(t, nil)
			put(t, dir+"/pip.exe", "MZ")
			put(t, dir+"/pip.exe.__target__", string(data))
			py = c.launcherPython(dir + "/pip.exe")
		} else {
			py = launcherLine(data)
		}
		if py == "" {
			return
		}
		if !pythonPath(py) || unix.Native(py) == py {
			t.Fatalf("%q is no full path", py)
		}
		low := strings.ToLower(strings.NewReplacer(`\`, "/").Replace(string(data)))
		if base := strings.ToLower(py[strings.LastIndexByte(py, '/')+1:]); !strings.Contains(low, base) || !strings.Contains(low, strings.ToLower(py[1:2])+":/") && !strings.Contains(low, "//?/volume{") {
			t.Errorf("%q is not named in the file", py)
		}
		if !target && (!bytes.Contains(data, []byte("#!")) || !bytes.Contains(data, []byte("PK\x03\x04"))) {
			t.Errorf("%q comes from no launcher", py)
		}
	})
}

// The interpreter of any batch file is one of four names, found in the text, and
// never named where the file is of another kind or brings its own.
func FuzzBatchProgram(f *testing.F) {
	for _, s := range []string{"@\"%_prog%\" x", "SET \"_prog=node\"\r\n", "php \"%~dp0composer.phar\" %*", "@REM nodes", "NODE.EXE", "x\\python", "python3 -m", "\xffnode\x00"} {
		f.Add(s, uint8(0))
		f.Add(s, uint8(3))
	}
	f.Fuzz(func(t *testing.T, text string, kind uint8) {
		c, dir := windowsRun(t, nil)
		name := dir + "/tool" + []string{".cmd", ".BAT", ".exe", ".cmd"}[kind%4]
		own := kind%4 == 3
		if own {
			put(t, dir+"/node.exe", "MZ")
		}
		got := c.batchProgram(name, text)
		switch got {
		case "":
		case "node", "php", "ruby", "python":
			if !strings.Contains(strings.ToLower(text), got) || kind%4 == 2 || own && got == "node" {
				t.Errorf("%s with %q starts %q", name, text, got)
			}
		default:
			t.Errorf("%q starts %q", text, got)
		}
		put(t, name, text)
		if found := probe.ProgramFiles(dir + "/tool"); len(found) == 0 {
			t.Error("no files to look for")
		}
	})
}
