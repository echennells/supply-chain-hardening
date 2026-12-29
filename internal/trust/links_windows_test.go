package trust_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// TestLinksAsWindows reads files through links in every way, and Windows says
// which file it is.
func TestLinksAsWindows(t *testing.T) {
	top := t.TempDir()
	if long, err := filepath.EvalSymlinks(top); err == nil {
		top = long
	}
	in := func(p string) string { return filepath.Join(top, filepath.FromSlash(p)) }
	for _, d := range []string{"a", "a/sub", "b", "b/sub", "b/sub/deep", "c", "c/x", "d", "e"} {
		if err := os.MkdirAll(in(d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(in(d+"/f"), []byte(d), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(in("f"), []byte("top"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction := func(link, target string) {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", in(link), in(target)).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	symlink := func(link, target string, dir bool) {
		line := `cmd /c mklink "` + in(link) + `" "` + target + `"`
		if dir {
			line = strings.Replace(line, "mklink", "mklink /D", 1)
		}
		cmd := exec.Command("cmd")
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line} // cmd reads quotes in its own way
		if out, err := cmd.CombinedOutput(); err != nil && os.Symlink("f", in("may")) != nil {
			t.Skip("this account may make no symbolic link: only an administrator can, or anybody in Developer Mode")
		} else if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	junction("a/j", "b/sub")                    // a\j -> b\sub
	symlink("a/s", `..\b\sub`, true)            // a\s -> b\sub
	symlink("a/whole", in("b/sub"), true)       // the same by its whole name
	symlink("b/sub/up", `..\f`, false)          // a\f through a\j, b\f through a\s
	symlink("b/sub/here", `f`, false)           //
	symlink("b/sub/down", `deep\f`, false)      //
	symlink("b/sub/deep/up2", `..\..\f`, false) //
	symlink("b/sub/across", `..\sub\f`, false)  // a\sub\f or b\sub\f
	symlink("b/sub/dirup", `..`, true)          //
	symlink("b/sub/top", strings.Repeat(`..\`, strings.Count(in("b/sub"), `\`))+strings.TrimPrefix(in("f"), filepath.VolumeName(top)+`\`), false)
	symlink("b/sub/above", strings.Repeat(`..\`, 30)+strings.TrimPrefix(in("f"), filepath.VolumeName(top)+`\`), false)
	symlink("b/sub/drive", strings.TrimPrefix(in("f"), filepath.VolumeName(top)), false) // \...\f, from the top of the drive
	symlink("d/fromtop", strings.TrimPrefix(in("a/j"), filepath.VolumeName(top)), true)
	symlink("d/drivedots", strings.TrimPrefix(in("a"), filepath.VolumeName(top))+`\j\..\f`, false)
	junction("c/k", "a/j")                // a junction to a junction
	junction("c/m", "a/s")                // a junction to a symbolic link
	junction("c/n", "a/j/deep")           // a junction through a junction
	symlink("d/k", `..\c\k`, true)        // a symbolic link to a junction
	symlink("d/round", `round`, false)    //
	symlink("d/slash", `../a/f`, false)   // Windows does not follow this one
	symlink("e/gone", `..\none\f`, false) //
	symlink("e/up", `..\a\j\up`, false)   // a link to a link behind a junction

	// A drive made with subst, for the folder drive: Windows starts from the
	// folder's own name.
	letter := ""
	for _, l := range "ZYXWVUTSRQP" {
		if _, err := os.Stat(string(l) + `:\`); err != nil {
			letter = string(l) + ":"
			break
		}
	}
	for _, d := range []string{"drive", "drive/cargo"} {
		if err := os.MkdirAll(in(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(in("drive/shared"), []byte("drive"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink("drive/cargo/fromtop", `\shared`, false)
	symlink("drive/cargo/up", `..\shared`, false)
	symlink("drive/above", `..\f`, false)
	symlink("drive/cargo/above", `..\..\f`, false)
	symlink("drive/cargo/whole", letter+`\shared`, false)
	if out, err := exec.Command("subst", letter, in("drive")).CombinedOutput(); err != nil {
		t.Fatalf("subst: %v %s", err, out)
	}
	defer exec.Command("subst", letter, "/D").Run()

	r, err := trust.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, p := range []string{`\shared`, `\cargo\fromtop`, `\cargo\up`, `\above`, `\cargo\above`, `\cargo\whole`} {
		p = letter + p
		want, werr := os.ReadFile(p)
		got, gerr := r.Peek(unix.FromNative(p), 100)
		if (werr == nil) != (gerr == nil) || string(want) != string(got.Head) {
			t.Errorf("%s: Windows reads %q (%v), Peek %q (%v)", p, want, werr, got.Head, gerr)
		}
	}
	n := 0
	for _, dir := range []string{"a/j", "a/s", "a/whole", "b/sub", "c/k", "c/m", "d/k", "a/j/dirup", "a/s/dirup", "c/k/dirup", "c/n", "d", "e", "a/j/deep", "a/s/deep", "c/k/deep", "d/fromtop", "d/fromtop/dirup"} {
		for _, name := range []string{"f", "up", "here", "down", "deep/up2", "up2", "across", "dirup/f", "dirup/sub/f", "top", "above", "round", "slash", "gone", "drive", "drivedots"} {
			p := in(dir + "/" + name)
			want, werr := os.ReadFile(p)
			got, gerr := r.Peek(unix.FromNative(p), 100)
			if (werr == nil) != (gerr == nil) || string(want) != string(got.Head) {
				t.Errorf("%s/%s: Windows reads %q (%v), Peek %q (%v)", dir, name, want, werr, got.Head, gerr)
			}
			h, herr := r.OpenFile(unix.FromNative(p), trust.User(unix.Self))
			text := make([]byte, 100)
			k := 0
			if herr == nil {
				k, _ = h.File().Read(text)
				h.Close()
			}
			if (werr == nil) != (herr == nil) || string(want) != string(text[:max(k, 0)]) {
				t.Errorf("%s/%s: Windows reads %q (%v), OpenFile %q (%v)", dir, name, want, werr, text[:max(k, 0)], herr)
			}
			if werr == nil {
				n++
			}
		}
	}
	if n < 60 {
		t.Errorf("only %d files to read, the test has lost its links", n)
	}

	// Below a handle, a relative link must not leave the folder.
	h, err := r.OpenDir(unix.FromNative(in("a/j")), trust.User(unix.Self))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if f, err := h.OpenFileAt("up"); err == nil {
		f.Close()
		t.Error("a link with .. left the folder of the handle")
	}
	f, err := h.OpenFileAt("across") // out and in again, which Windows judges by the names
	if err == nil {
		f.Close()
		t.Error("a link that names the folder from outside was followed")
	}
	if f, err = h.OpenFileAt("down"); err != nil {
		t.Errorf("a link that stays below: %v", err)
	} else {
		f.Close()
	}
}
