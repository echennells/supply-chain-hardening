package trust_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const everyUser = "*S-1-5-32-545"

func icacls(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		t.Fatalf("icacls %q: %v\n%s", args, err, out)
	}
}

// ownFolder is a real folder for the account alone, for Windows and for sch.
func ownFolder(t *testing.T) (native, own string, r *trust.Resolver) {
	t.Helper()
	native = t.TempDir()
	sid, err := unix.SID()
	if err != nil {
		t.Fatal(err)
	}
	icacls(t, native, "/inheritance:r", "/grant:r", "*"+sid+":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	if r, err = trust.System(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return native, unix.FromNative(native), r
}

func TestQuoteOnWindows(t *testing.T) {
	for s, want := range map[string]string{
		"/C/Users/ann": `C:\Users\ann`, "/C": `C:\`, "/C/Program Files/x": `"C:\Program Files\x"`, `\\server\share`: `\\server\share`, "npm": "npm",
		"/C/a\nb": `"C:\\a\nb"`, "/C/\u00fc": `"C:\\\u00fc"`, `/C/a"b`: `"C:\\a\"b"`, "": `""`, "a b": `"a b"`,
	} {
		if got := trust.Quote(s); got != want {
			t.Errorf("Quote(%q) = %s, want %s", s, got, want)
		}
	}
	for _, s := range shellWordCases() {
		if q := trust.Quote(s); !report.Printable(q) {
			t.Errorf("Quote(%q) = %q is not printable ASCII", s, q)
		}
	}
}

// A folder found in another case, or under a short name, has one name for sch.
func TestTrueNamesOfFolders(t *testing.T) {
	native, own, r := ownFolder(t)
	if err := os.MkdirAll(filepath.Join(native, `Mixed Case Folder\Sub`), 0o700); err != nil {
		t.Fatal(err)
	}
	ways := []string{own + "/mixed case folder/SUB", own + "/Mixed Case Folder/Sub"}
	if _, err := os.Stat(filepath.Join(native, `MIXEDC~1\sub`)); err == nil {
		ways = append(ways, own+"/MIXEDC~1/sub")
	}
	for _, way := range ways {
		h, err := r.OpenDir(way, trust.User(unix.Self))
		if err != nil {
			t.Fatalf("%s: %v", way, err)
		}
		if !strings.HasSuffix(h.Path(), "/Mixed Case Folder/Sub") {
			t.Errorf("%s is %s", way, h.Path())
		}
		h.Close()
	}
}

// Others may add entries to C:\ and C:\ProgramData. Such a folder can lie on the
// way, and nothing is written in it. One that they can change stops all below it.
func TestFoldersOnTheWay(t *testing.T) {
	native, own, r := ownFolder(t)
	for name, grant := range map[string]string{"add": ":(WD,AD)", "change": ":(OI)(CI)M", "read": ":(OI)(CI)RX"} {
		if err := os.MkdirAll(filepath.Join(native, name, "below"), 0o700); err != nil {
			t.Fatal(err)
		}
		icacls(t, filepath.Join(native, name), "/grant", everyUser+grant)
	}
	for dir, want := range map[string]bool{"add": false, "add/below": true, "change": false, "change/below": false, "read": true, "read/below": true} {
		h, err := r.OpenDir(own+"/"+dir, trust.User(unix.Self))
		if (err == nil) != want {
			t.Errorf("%s: %v, want it open: %v", dir, err, want)
		}
		if err == nil {
			h.Close()
		} else if !strings.Contains(err.Error(), "which other accounts can change") {
			t.Errorf("%s: the reason is %v", dir, err)
		}
	}
}

// The command in a refusal can be pasted into both shells, or there is none.
func TestWhoCanChange(t *testing.T) {
	native, own, r := ownFolder(t)
	for name, there := range map[string]bool{"open": true, "two words": true, "R&D (old)": true, "J\u00f6rg": false, "$x": false, "%TEMP%": false, "a`b": false} {
		if err := os.Mkdir(filepath.Join(native, name), 0o700); err != nil {
			t.Fatal(err)
		}
		icacls(t, filepath.Join(native, name), "/grant", everyUser+":(OI)(CI)M")
		_, err := r.OpenDir(own+"/"+name, trust.User(unix.Self))
		if err == nil {
			t.Fatalf("%s is taken", name)
		}
		_, command, _ := strings.Cut(err.Error(), "to see them: ")
		// The way to it can have another name: %TEMP% is a short one on some machines.
		if want := `\` + filepath.Base(native) + `\` + name + `"`; there != (strings.HasPrefix(command, `icacls "`) && strings.Contains(command, want)) || !there && command != "" {
			t.Errorf("%s: %q in %v, want %q: %v", name, command, err, want, there)
		}
	}
}

// Windows starts a file by the end of its name, whatever its access list says.
func TestProgramsOnWindows(t *testing.T) {
	native, own, r := ownFolder(t)
	for name, want := range map[string]bool{"tool.exe": true, "tool.CMD": true, "tool.bat": true, "tool.com": true, "tool": false, "tool.ps1": false, "tool.exe.txt": false} {
		if err := os.WriteFile(filepath.Join(native, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, exec, err := r.Look(own + "/" + name); err != nil || exec != want {
			t.Errorf("Look %s: %v %v, want %v", name, exec, err, want)
		}
		if path, err := r.ResolveExec(own+"/"+name, trust.User(unix.Self)); (err == nil) != want {
			t.Errorf("ResolveExec %s: %q %v, want %v", name, path, err, want)
		}
	}
	icacls(t, filepath.Join(native, "tool.exe"), "/grant", everyUser+":M")
	if _, err := r.ResolveExec(own+"/tool.exe", trust.User(unix.Self)); err == nil {
		t.Error("a program that others can change is taken")
	}
}

// A junction leads where Windows goes, and a link to a share leads nowhere for sch.
func TestLinksOnWindows(t *testing.T) {
	native, own, r := ownFolder(t)
	at := func(name string) string { return filepath.Join(native, name) }
	if err := os.MkdirAll(at(`real\sub`), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", at("junction"), at("real")).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	p, err := r.Peek(own+"/junction/sub", 0)
	if err != nil || !strings.HasSuffix(p.Path, "/real/sub") {
		t.Errorf("the junction leads to %q %v", p.Path, err)
	}
	h, err := r.OpenDir(own+"/junction/sub", trust.User(unix.Self))
	if err != nil {
		t.Fatalf("an own junction is refused: %v", err)
	}
	h.Close()
	if os.Symlink(`\\localhost\none\x`, at("far")) != nil || os.Symlink("far", at("loop")) != nil || os.Remove(at("loop")) != nil || os.Symlink("loop", at("loop")) != nil {
		t.Skip("this account may make no symbolic link")
	}
	if _, _, err := r.Look(own + "/far"); err == nil || !strings.Contains(err.Error(), "on no drive") {
		t.Errorf("a link to a share: %v", err)
	}
	if _, _, err := r.Look(own + "/loop"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Errorf("a link to itself: %v", err)
	}
}
