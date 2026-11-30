//go:build linux || darwin

package trust_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// fuzzTree is a fake root with trusted and untrusted parts and links of every
// kind, including ones that try to leave the root.
func fuzzTree(t testing.TB) (*testfs.Tree, *trust.Resolver) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr/lib/real", "/l", "/fz", "/a/b/c")
	tr.File("/etc/shadow", "s", 0, 0, 0o640)
	tr.File("/usr/lib/real/f", "f", 0, 0, 0o644)
	tr.File("/a/b/c/f", "f", 0, 0, 0o644)
	tr.Dir("/tmp", 0, 0, 0o1777)
	tr.File("/tmp/f", "", 0, 0, 0o644)
	tr.Dir("/g", 0, 0, 0o775)
	tr.File("/g/f", "", 0, 0, 0o644)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, u, 0o755)
	tr.File("/home/u/f", "", u, u, 0o644)
	tr.Dir("/home/n", testfs.Nobody, testfs.Nobody, 0o755)
	tr.File("/home/n/f", "", testfs.Nobody, testfs.Nobody, 0o644)
	tr.FIFO("/etc/fifo", 0, 0, 0o644)
	tr.Link("/l/up", "..", 0, 0)
	tr.Link("/l/upup", "../..", 0, 0)
	tr.Link("/l/abs", "/etc", 0, 0)
	tr.Link("/l/tmp", "/tmp", 0, 0)
	tr.Link("/l/home", "/home/u", 0, 0)
	tr.Link("/l/nobody", "/home/n", 0, 0)
	tr.Link("/l/mine", "/usr/lib", u, u)
	tr.Link("/l/theirs", "/usr/lib", testfs.Nobody, testfs.Nobody)
	tr.Link("/l/loop", "loop", 0, 0)
	tr.Link("/l/rel", "../usr/lib/real", 0, 0)
	tr.Link("/l/dangling", "/nope", 0, 0)
	tr.Link("/home/u/out", "/etc", u, u)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return tr, r
}

// checkHandle re-derives the verdict independently, with lstat on host paths:
// the handle's physical path has no link on it, every component and the root
// pass the policy, and the handle is the inode at that path. A handle that
// fails this escaped the root or got past the rule.
func checkHandle(t *testing.T, tr *testfs.Tree, h *trust.Handle, pol trust.Policy, input string) {
	t.Helper()
	defer h.Close()
	p := h.Path()
	if p == "" || p[0] != '/' || filepath.Clean(p) != p {
		t.Fatalf("%q: handle path %q is not clean", input, p)
	}
	ok := func(st *syscall.Stat_t) bool {
		owner := st.Uid == 0 || (pol.UID() > 0 && int(st.Uid) == pol.UID())
		return owner && st.Mode&0o022 == 0
	}
	var st syscall.Stat_t
	cur := tr.Root
	if err := syscall.Lstat(cur, &st); err != nil || !ok(&st) {
		t.Fatalf("%q: root not trusted but handle given", input)
	}
	if p != "/" {
		for _, c := range strings.Split(p[1:], "/") {
			cur = filepath.Join(cur, c)
			if err := syscall.Lstat(cur, &st); err != nil {
				t.Fatalf("%q: handle path %q: %s: %v", input, p, cur, err)
			}
			if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
				t.Fatalf("%q: handle path %q has a link at %s", input, p, cur)
			}
			if !ok(&st) {
				t.Fatalf("%q: handle path %q: %s fails the rule (uid %d mode %o) for %v", input, p, cur, st.Uid, st.Mode, pol)
			}
		}
	}
	if uint64(st.Ino) != h.Info().Ino || uint64(st.Dev) != h.Info().Dev {
		t.Fatalf("%q: handle is not the inode at %q", input, p)
	}
	if !strings.HasPrefix(cur, tr.Root) {
		t.Fatalf("%q: left the root: %s", input, cur)
	}
}

var policies = []trust.Policy{trust.Root(), trust.User(u)}

func FuzzOpenPath(f *testing.F) {
	for _, s := range []string{
		"/", "/etc", "/etc/shadow", "/l/up/etc/shadow", "/l/upup/etc", "/l/abs/shadow",
		"/l/tmp/f", "/l/home/f", "/l/nobody/f", "/l/mine/real/f", "/l/theirs/real/f",
		"/l/loop", "/l/rel/f", "/l/dangling", "/home/u/out/shadow", "/etc/fifo", "/g/f",
		"/etc/../etc", "//etc", "/etc/", "etc", "", "/etc/\x00", "/a/b/c/f", "/a/b/c/f/x",
	} {
		f.Add(s)
	}
	tr, r := fuzzTree(f)
	f.Fuzz(func(t *testing.T, path string) {
		for _, pol := range policies {
			if h, err := r.OpenFile(path, pol); err == nil {
				checkHandle(t, tr, h, pol, path)
			}
			if h, err := r.OpenDir(path, pol); err == nil {
				checkHandle(t, tr, h, pol, path)
			}
		}
	})
}

// FuzzLinkTarget puts an arbitrary target on a root-owned link and resolves
// through it: "..", absolute, long, looping and odd targets alike.
func FuzzLinkTarget(f *testing.F) {
	for _, s := range []string{
		"..", "../..", "../../../../..", "/", "/etc", "/etc/shadow", "../etc/shadow", "../../etc/shadow",
		"/../../etc", "a", ".", "./.", "../l/loop", "/l/up/l/up/l/up", "../home/u", "/home/n",
		"../tmp", "/l/mine/../../etc", "/fz/link", "link", strings.Repeat("../", 300) + "etc",
		strings.Repeat("a/", 2000), "/a/b/c/../../b/c/f", "\n", "$(id)",
	} {
		f.Add(s)
	}
	tr, r := fuzzTree(f)
	link := tr.Path("/fz/link")
	f.Fuzz(func(t *testing.T, target string) {
		if target == "" || strings.IndexByte(target, 0) >= 0 || len(target) >= 4096 {
			return // not a link target the kernel accepts
		}
		os.Remove(link)
		if err := os.Symlink(target, link); err != nil {
			return
		}
		if err := os.Lchown(link, 0, 0); err != nil {
			t.Fatal(err)
		}
		for _, pol := range policies {
			for _, p := range []string{"/fz/link", "/fz/link/f", "/fz/link/shadow", "/fz/link/real/f"} {
				if h, err := r.OpenFile(p, pol); err == nil {
					checkHandle(t, tr, h, pol, target+" via "+p)
				}
				if h, err := r.OpenDir(p, pol); err == nil {
					checkHandle(t, tr, h, pol, target+" via "+p)
				}
			}
			base, err := r.OpenDir("/fz", pol)
			if err != nil {
				t.Fatal(err)
			}
			if h, err := base.OpenDirAt("link"); err == nil {
				checkHandle(t, tr, h, pol, target+" via handle")
			}
			if h, err := base.OpenFileAt("link"); err == nil {
				checkHandle(t, tr, h, pol, target+" via handle")
			}
			base.Close()
		}
	})
}
