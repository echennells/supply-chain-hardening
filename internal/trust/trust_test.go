//go:build linux || darwin || windows

package trust_test

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const u = testfs.UID

func resolver(t *testing.T, tr *testfs.Tree) *trust.Resolver {
	t.Helper()
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// refused asserts a lookup failed with a trust.Error naming want (and owner
// and mode, when wantOwner >= 0).
func refused(t *testing.T, h *trust.Handle, err error, wantPath, wantReason string, wantOwner int64, wantMode uint32) {
	t.Helper()
	if err == nil {
		h.Close()
		t.Fatalf("accepted %s; want refused (%s)", h.Path(), wantReason)
	}
	var te *trust.Error
	if !errors.As(err, &te) {
		t.Fatalf("error %T %v is not a *trust.Error", err, err)
	}
	wantReason = said(wantReason)
	if te.Path != wantPath || !strings.Contains(te.Reason, wantReason) {
		t.Fatalf("refused %q for %q; want %q for %q", te.Path, te.Reason, wantPath, wantReason)
	}
	if wantOwner >= 0 {
		if te.Mode&unix.S_IFMT != unix.S_IFLNK {
			wantMode = shown(wantMode, te.Mode&unix.S_IFMT == unix.S_IFDIR, wantOwner)
		}
		if te.Owner != wantOwner || te.Mode&0o7777 != wantMode {
			t.Fatalf("refusal names owner %d mode %04o; want %d %04o (%v)", te.Owner, te.Mode&0o7777, wantOwner, wantMode, err)
		}
		msg := err.Error()
		if !namesOwner(msg, wantOwner, wantMode) {
			t.Fatalf("message %q does not name owner and mode", msg)
		}
	}
}

func accepted(t *testing.T, h *trust.Handle, err error, wantPath string) *trust.Handle {
	t.Helper()
	if err != nil {
		t.Fatalf("refused, want accepted at %s: %v", wantPath, err)
	}
	if h.Path() != wantPath {
		t.Fatalf("handle path %s; want %s", h.Path(), wantPath)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// sameInode asserts the handle is the very inode at fake path p.
func sameInode(t *testing.T, tr *testfs.Tree, h *trust.Handle, p string) {
	t.Helper()
	st, ok := tr.Stat(p)
	if !ok {
		t.Fatalf("%s missing", p)
	}
	if h.Info().Ino != uint64(st.Ino) || h.Info().Dev != uint64(st.Dev) {
		t.Fatalf("handle is not the inode at %s", p)
	}
}

func TestWithoutProcessPaths(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/lib", "/proc/self/cwd", "/dev/fd")
	tr.Link("/usr/lib/site", "../../proc/self/cwd", 0, 0)
	tr.Link("/usr/lib/fd", "/dev/fd", 0, 0)
	tr.Link("/usr/lib/static", "/usr/lib", 0, 0)
	r := resolver(t, tr)
	pol := trust.User(u)
	strict := pol.WithoutProcessPaths()
	for _, p := range []string{"/proc/self/cwd", "/usr/lib/site", "/usr/lib/fd"} {
		h, err := r.OpenDir(p, pol)
		if err != nil {
			t.Fatal(err)
		}
		h.Close()
		if _, err := r.LookForChild(p); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("child lookup did not refuse %q", p)
		}
		if h, err := r.OpenDir(p, strict); err == nil || errors.Is(err, fs.ErrNotExist) {
			if h != nil {
				h.Close()
			}
			t.Fatalf("ambiguous path %q accepted or reported absent", p)
		}
	}
	if f, err := r.LookForChild("/usr/lib/static"); err != nil || f.Path != "/usr/lib" {
		t.Fatalf("ordinary child lookup failed: %v", err)
	}
	h, err := r.OpenDir("/usr/lib/static", strict)
	accepted(t, h, err, "/usr/lib")
}

func TestTrustedChainControl(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc/profile.d")
	tr.File("/etc/profile.d/x.sh", "x", 0, 0, 0o644)
	r := resolver(t, tr)

	d, err := r.OpenDir("/etc/profile.d", trust.Root())
	d = accepted(t, d, err, "/etc/profile.d")
	sameInode(t, tr, d, "/etc/profile.d")
	f, err := r.OpenFile("/etc/profile.d/x.sh", trust.Root())
	f = accepted(t, f, err, "/etc/profile.d/x.sh")
	sameInode(t, tr, f, "/etc/profile.d/x.sh")
	b, err := io.ReadAll(f.File())
	if err != nil || string(b) != "x" {
		t.Fatalf("read %q %v", b, err)
	}
	root, err := r.OpenDir("/", trust.Root())
	accepted(t, root, err, "/")
	// The same files are trusted for a user too (root's components count).
	f2, err := r.OpenFile("/etc/profile.d/x.sh", trust.User(u))
	accepted(t, f2, err, "/etc/profile.d/x.sh")
}

func TestOwners(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/.npmrc", "a=1", u, u, 0o600)
	tr.Dir("/home/n", testfs.Nobody, testfs.Nobody, 0o755)
	tr.File("/home/n/f", "", testfs.Nobody, testfs.Nobody, 0o644)
	tr.Dirs("/etc")
	tr.File("/etc/userfile", "", u, u, 0o644) // a user's file in a root dir
	r := resolver(t, tr)

	// Root refuses the user's directory, naming it, its owner and its mode.
	h, err := r.OpenFile("/home/u/.npmrc", trust.Root())
	refused(t, h, err, "/home/u", "not owned by root", u, 0o755)
	h, err = r.OpenFile("/etc/userfile", trust.Root())
	refused(t, h, err, "/etc/userfile", "not owned by root", u, 0o644)
	// CONTROL: the user's own file is trusted for that user.
	h, err = r.OpenFile("/home/u/.npmrc", trust.User(u))
	accepted(t, h, err, "/home/u/.npmrc")
	h, err = r.OpenFile("/etc/userfile", trust.User(u))
	accepted(t, h, err, "/etc/userfile")
	// Another account's files are not the user's.
	h, err = r.OpenFile("/home/n/f", trust.User(u))
	refused(t, h, err, "/home/n", "owned by neither root nor uid 1000", testfs.Nobody, 0o755)
	h, err = r.OpenFile("/home/u/.npmrc", trust.User(testfs.Nobody))
	refused(t, h, err, "/home/u", "owned by neither root nor uid 65534", u, 0o755)
	// User(0) is the root policy.
	h, err = r.OpenFile("/home/u/.npmrc", trust.User(0))
	refused(t, h, err, "/home/u", "not owned by root", u, 0o755)
}

func TestModes(t *testing.T) {
	cases := []struct {
		mode   uint32
		reason string // "" = trusted
	}{
		{0o777, "writable by others"},
		{0o775, "writable by group"},
		{0o1777, "writable by others"}, // sticky does not make it trusted
		{0o757, "writable by others"},
		{0o770, "writable by group"},
		{0o2775, "writable by group"},
		{0o755, ""}, // CONTROLS
		{0o555, ""},
		{0o700, ""},
		{0o711, ""},
		{0o2755, ""},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%04o", c.mode), func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/a")
			tr.Dir("/a/d", 0, 0, c.mode)
			tr.File("/a/d/f", "", 0, 0, 0o644)
			tr.File("/a/f", "", 0, 0, c.mode&0o777)
			r := resolver(t, tr)
			for _, pol := range []trust.Policy{trust.Root(), trust.User(u)} {
				h, err := r.OpenFile("/a/d/f", pol)
				if c.reason == "" || addOnlyOnWay && c.mode&0o1000 != 0 {
					accepted(t, h, err, "/a/d/f")
				} else {
					refused(t, h, err, "/a/d", c.reason, 0, c.mode)
				}
				fileReason := c.reason
				h, err = r.OpenFile("/a/f", pol)
				if fileReason == "" {
					accepted(t, h, err, "/a/f")
				} else {
					refused(t, h, err, "/a/f", fileReason, 0, c.mode&0o777)
				}
			}
		})
	}
	// The user's own group-writable directory is still refused for the user.
	tr := testfs.New(t)
	tr.Dir("/h", u, u, 0o775)
	r := resolver(t, tr)
	h, err := r.OpenDir("/h", trust.User(u))
	refused(t, h, err, "/h", "writable by group", u, 0o775)
}

func TestRootDirItselfJudged(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc")
	r := resolver(t, tr)
	h, err := r.OpenDir("/etc", trust.Root())
	accepted(t, h, err, "/etc") // CONTROL
	tr.Dir("/", 0, 0, 0o777)
	h, err = r.OpenDir("/etc", trust.Root())
	refused(t, h, err, "/", "writable by others", 0, 0o777)
}

func TestLinks(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/lib/real", "/etc")
	tr.File("/usr/lib/real/f", "real", 0, 0, 0o644)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.Link("/etc/rootlink", "../usr/lib/real", 0, 0)
	tr.Link("/etc/userlink", "/usr/lib/real", u, u)
	tr.Link("/etc/nobodylink", "/usr/lib/real", testfs.Nobody, testfs.Nobody)
	tr.Link("/home/u/mylink", "/usr/lib/real/f", u, u)
	tr.Link("/etc/filelink", "/usr/lib/real/f", 0, 0)
	r := resolver(t, tr)

	// CONTROL: a root-owned link is followed (its 0777 link mode means nothing).
	h, err := r.OpenFile("/etc/rootlink/f", trust.Root())
	h = accepted(t, h, err, "/usr/lib/real/f")
	sameInode(t, tr, h, "/usr/lib/real/f")
	h, err = r.OpenFile("/etc/filelink", trust.Root())
	accepted(t, h, err, "/usr/lib/real/f")
	h, err = r.OpenDir("/etc/rootlink", trust.Root())
	accepted(t, h, err, "/usr/lib/real")

	// A link owned by another account is refused, even to a trusted target.
	st, _ := tr.Stat("/etc/userlink")
	h, err = r.OpenFile("/etc/userlink/f", trust.Root())
	refused(t, h, err, "/etc/userlink", "a link not owned by root", u, uint32(st.Mode)&0o7777)
	// CONTROL: the user's own link is fine for the user.
	h, err = r.OpenFile("/etc/userlink/f", trust.User(u))
	accepted(t, h, err, "/usr/lib/real/f")
	h, err = r.OpenFile("/home/u/mylink", trust.User(u))
	accepted(t, h, err, "/usr/lib/real/f")
	// Another account's link is not.
	st, _ = tr.Stat("/etc/nobodylink")
	h, err = r.OpenFile("/etc/nobodylink/f", trust.User(u))
	refused(t, h, err, "/etc/nobodylink", "a link owned by neither root nor uid 1000", testfs.Nobody, uint32(st.Mode)&0o7777)
}

// A root-owned link is judged by its target's chain too.
func TestRootLinkToUntrustedTarget(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/tmp")
	mode := uint32(0o1777)
	if addOnlyOnWay {
		mode = 0o777
	}
	tr.Dir("/tmp/open", 0, 0, mode)
	tr.File("/tmp/open/payload", "", 0, 0, 0o644)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/tool", "", u, u, 0o755)
	tr.Link("/etc/a", "/tmp/open/payload", 0, 0)
	tr.Link("/etc/b", "/home/u/tool", 0, 0)
	r := resolver(t, tr)
	h, err := r.OpenFile("/etc/a", trust.Root())
	refused(t, h, err, "/tmp/open", "writable by others", 0, mode)
	h, err = r.OpenFile("/etc/b", trust.Root())
	refused(t, h, err, "/home/u", "not owned by root", u, 0o755)
	h, err = r.OpenFile("/etc/b", trust.User(u)) // CONTROL
	accepted(t, h, err, "/home/u/tool")
}

func TestDotDot(t *testing.T) {
	// Names of one letter at the top are drives of Windows.
	tr := testfs.New(t)
	tr.Dirs("/aa/b/c", "/xx")
	tr.File("/xx/f", "x", 0, 0, 0o644)
	tr.Link("/aa/b/c/up", "../../../xx/f", 0, 0)              // stays inside: /xx/f
	tr.Link("/aa/b/c/escape", "../../../../etc/shadow", 0, 0) // one ".." too many
	tr.Link("/aa/b/c/deep", "../../../../../../../../xx/f", 0, 0)
	tr.Link("/aa/b/c/dotty", "./.././../b/./c/../../../xx/f", 0, 0)
	r := resolver(t, tr)

	h, err := r.OpenFile("/aa/b/c/up", trust.Root()) // CONTROL
	accepted(t, h, err, "/xx/f")
	h, err = r.OpenFile("/aa/b/c/dotty", trust.Root()) // CONTROL
	accepted(t, h, err, "/xx/f")
	if runtime.GOOS == "windows" { // such a link leads nowhere there
		for _, p := range []string{"escape", "deep"} {
			if h, err := r.OpenFile("/aa/b/c/"+p, trust.Root()); err == nil {
				h.Close()
				t.Errorf("%s: opened", p)
			}
		}
	} else {
		h, err = r.OpenFile("/aa/b/c/escape", trust.Root())
		refused(t, h, err, "/", "climb above the root", -1, 0)
		h, err = r.OpenFile("/aa/b/c/deep", trust.Root())
		refused(t, h, err, "/", "climb above the root", -1, 0)
	}
	// ".." in the path asked for is refused outright.
	for _, p := range []string{"/aa/../xx/f", "/aa/b/..", "/xx/./f", "/xx//f", "/xx/f/", "xx/f", "", "/xx/f\x00"} {
		h, err = r.OpenFile(p, trust.Root())
		if err == nil {
			h.Close()
			t.Fatalf("accepted %q", p)
		}
	}
	// From a handle, a ".." that leaves it is refused; CONTROL: plain names work.
	base, err := r.OpenDir("/aa/b", trust.Root())
	base = accepted(t, base, err, "/aa/b")
	h, err = base.OpenDirAt("c")
	accepted(t, h, err, "/aa/b/c")
	tr.Link("/aa/b/out", "../../xx", 0, 0)
	h, err = base.OpenDirAt("out")
	named := "/aa/b"
	if runtime.GOOS == "windows" {
		named = "/aa/b/out" // the link itself
	}
	refused(t, h, err, named, "leave the starting directory", -1, 0)
	for _, n := range []string{"..", ".", "c/x", "", "a\x00"} {
		h, err = base.OpenDirAt(n)
		if err == nil {
			h.Close()
			t.Fatalf("OpenDirAt(%q) accepted", n)
		}
	}
}

// An absolute link target restarts at the resolver root: in a fake root it can
// never reach the real /etc.
func TestAbsoluteLinkStaysInRoot(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/opt")
	tr.File("/etc/shadow", "fake shadow", 0, 0, 0o640)
	tr.Link("/opt/abs", "/etc/shadow", 0, 0)
	tr.Link("/opt/absdir", "/etc", 0, 0)
	tr.Link("/opt/missing", "/nonexistent/x", 0, 0)
	r := resolver(t, tr)
	h, err := r.OpenFile("/opt/abs", trust.Root())
	h = accepted(t, h, err, "/etc/shadow")
	sameInode(t, tr, h, "/etc/shadow")
	b, _ := io.ReadAll(h.File())
	if string(b) != "fake shadow" {
		t.Fatalf("read %q: escaped the fake root", b)
	}
	h, err = r.OpenDir("/opt/absdir", trust.Root())
	accepted(t, h, err, "/etc")
	h, err = r.OpenFile("/opt/missing", trust.Root())
	refused(t, h, err, "/nonexistent", "does not exist", -1, 0)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%v is not ErrNotExist", err)
	}
	if runtime.GOOS == "windows" {
		return // a full target would name a drive of the machine; these are relative there
	}
	// From a handle too.
	base, err := r.OpenDir("/opt", trust.Root())
	base = accepted(t, base, err, "/opt")
	h, err = base.OpenFileAt("abs")
	accepted(t, h, err, "/etc/shadow")
}

func TestLinkChains(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/c")
	tr.File("/c/end", "e", 0, 0, 0o644)
	// /c/l1 -> l2 -> ... -> lN -> end
	const n = trust.MaxLinks + 1
	for i := 1; i <= n; i++ {
		target := fmt.Sprintf("l%d", i+1)
		if i == n {
			target = "end"
		}
		tr.Link(fmt.Sprintf("/c/l%d", i), target, 0, 0)
	}
	tr.Link("/c/self", "self", 0, 0)
	tr.Link("/c/ping", "pong", 0, 0)
	tr.Link("/c/pong", "/c/ping", 0, 0)
	r := resolver(t, tr)
	// CONTROL: exactly MaxLinks links (l2 .. l41) resolve.
	h, err := r.OpenFile("/c/l2", trust.Root())
	accepted(t, h, err, "/c/end")
	// One more is refused.
	h, err = r.OpenFile("/c/l1", trust.Root())
	refused(t, h, err, fmt.Sprintf("/c/l%d", trust.MaxLinks+1), "more than 40 links", -1, 0)
	for _, p := range []string{"/c/self", "/c/ping"} {
		h, err = r.OpenFile(p, trust.Root())
		if err == nil || !strings.Contains(err.Error(), "more than 40 links") {
			if h != nil {
				h.Close()
			}
			t.Fatalf("%s: %v; want a link-limit refusal", p, err)
		}
	}
}

func TestKinds(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/d")
	tr.File("/d/f", "", 0, 0, 0o644)
	tr.FIFO("/d/fifo", 0, 0, 0o644)
	r := resolver(t, tr)
	h, err := r.OpenDir("/d/f", trust.Root())
	refused(t, h, err, "/d/f", "not a directory", -1, 0)
	h, err = r.OpenFile("/d/f/x", trust.Root())
	refused(t, h, err, "/d/f", "not a directory", -1, 0)
	h, err = r.OpenFile("/d", trust.Root())
	refused(t, h, err, "/d", "is a directory", -1, 0)
	// A FIFO is refused, and the lookup does not hang on it.
	done := make(chan error, 1)
	go func() {
		h, err := r.OpenFile("/d/fifo", trust.Root())
		if h != nil {
			h.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file or a directory") {
			t.Fatalf("fifo: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lookup hung on a FIFO")
	}
	h, err = r.OpenFile("/d/missing", trust.Root())
	refused(t, h, err, "/d/missing", "does not exist", -1, 0)
}

// The handle is the file that was judged: replacing the path afterwards does
// not change what the caller reads.
func TestHandleOutlivesPath(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/d")
	tr.File("/d/f", "judged", 0, 0, 0o644)
	r := resolver(t, tr)
	h, err := r.OpenFile("/d/f", trust.Root())
	h = accepted(t, h, err, "/d/f")
	if err := os.Rename(tr.Path("/d/f"), tr.Path("/d/old")); err != nil {
		t.Fatal(err)
	}
	tr.File("/d/f", "swapped", u, u, 0o666)
	b, _ := io.ReadAll(h.File())
	if string(b) != "judged" {
		t.Fatalf("handle read %q", b)
	}
	d, err := r.OpenDir("/d", trust.Root())
	d = accepted(t, d, err, "/d")
	if err := os.Rename(tr.Path("/d"), tr.Path("/moved")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("Windows moves no folder that a program has open")
		}
		t.Fatal(err)
	}
	tr.Dir("/d", u, u, 0o777)
	f, err := d.OpenFileAt("old") // still the judged directory, now at /moved
	f = accepted(t, f, err, "/d/old")
	sameInode(t, tr, f, "/moved/old")
}

func TestErrorMessageIsOneLine(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/d")
	name := "evil\nname$(id)"
	testfs.NotOnWindows(t, "no name there holds the end of a line")
	tr.Dir("/d/"+name, u, u, 0o777)
	r := resolver(t, tr)
	_, err := r.OpenDir("/d/"+name, trust.Root())
	if err == nil || strings.ContainsAny(err.Error(), "\n\r") {
		t.Fatalf("message %q", err)
	}
	if !strings.Contains(err.Error(), `"/d/evil\nname$(id)"`) {
		t.Fatalf("message %q does not quote the name", err)
	}
}

// R4-2: a resolver's root is never found from the working directory. Run from
// a directory holding a "root" that would be trusted: refused all the same.
func TestOpenRefusesRelativeRoot(t *testing.T) {
	t.Chdir("/")
	for _, dir := range []string{"", ".", "tmp", "./tmp", "../"} {
		if r, err := trust.Open(dir); err == nil {
			r.Close()
			t.Fatalf("Open(%q) accepted a relative root", dir)
		} else if !strings.Contains(err.Error(), "must be an absolute path") {
			t.Fatalf("Open(%q): %v", dir, err)
		}
	}
	r, err := trust.Open("/") // CONTROL
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
}
