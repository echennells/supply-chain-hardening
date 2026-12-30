//go:build darwin

package trust_test

// The macOS ACL round (2d-macos-acl): an APFS ACL is seen whoever runs sch.
// The xattr root read it from (com.apple.system.Security) answers EPERM to
// every other account, so before this round the user half saw no ACL at all
// (MEASURED on macos-15, run 48429699934). These tests need no root: the
// caller owns the tree (the runner account in CI's first run, root in its
// second) and /bin/chmod +a sets the entries, as an owner or an MDM would.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

func chmodPlusA(t *testing.T, ace string, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if out, err := exec.Command("/bin/chmod", "+a", ace, p).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a %q %s: %v %s", ace, p, err, out)
		}
	}
}

// callerTree is a 0755 directory under /tmp that the caller owns.
func callerTree(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "sch-acl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("/bin/chmod", "-R", "-N", base).Run()
		os.RemoveAll(base)
	})
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	return base
}

func callerPolicy() trust.Policy {
	if os.Geteuid() == 0 {
		return trust.Root()
	}
	return trust.User(os.Geteuid())
}

func mkdirs(t *testing.T, base string, names ...string) {
	t.Helper()
	for _, n := range names {
		p := filepath.Join(base, n)
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func mkfile(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(p, []byte("TOKEN\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

// newFile makes a file as safefs makes its temporary files: O_CREAT|O_EXCL, 0600.
func newFile(t *testing.T, p string) {
	t.Helper()
	fd, err := unix.Open(p, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
}

// HasACL, DirHasACL and HasDefaultACL answer the same for root and for the
// account that owns the files. HasDefaultACL (XR1-5) is true for a directory
// whose new files inherit an entry: one with file_inherit, allow or deny (a
// new file inherits a deny too, and a later rewrite would then meet a file
// with an ACL). A directory entry that only directories inherit gives a new
// file nothing (MEASURED, run 48429699934).
func TestDarwinACLSeenByAnyCaller(t *testing.T) {
	b := callerTree(t)
	mkdirs(t, b, "plain", "inherit", "inheritonly", "inheritdeny", "dirinherit", "listonly")
	mkfile(t, b+"/plain/f", 0o600)
	mkfile(t, b+"/plain/allow", 0o600)
	mkfile(t, b+"/plain/deny", 0o644)
	mkfile(t, b+"/inherit/old", 0o600) // made before its directory's entry: it has none
	chmodPlusA(t, "user:daemon allow read", b+"/plain/allow")
	chmodPlusA(t, "user:daemon deny read", b+"/plain/deny")
	chmodPlusA(t, "user:daemon allow read,file_inherit", b+"/inherit")
	chmodPlusA(t, "user:daemon allow read,file_inherit,only_inherit", b+"/inheritonly")
	chmodPlusA(t, "user:daemon deny read,file_inherit", b+"/inheritdeny")
	chmodPlusA(t, "user:daemon allow list,add_file,directory_inherit", b+"/dirinherit")
	chmodPlusA(t, "user:daemon allow list", b+"/listonly")
	newFile(t, b+"/inherit/new")
	newFile(t, b+"/dirinherit/new")
	for _, c := range []struct {
		path          string
		acl, inherits bool
	}{
		{"/plain", false, false},
		{"/plain/f", false, false},
		{"/plain/allow", true, false},
		{"/plain/deny", true, false},
		{"/inherit", true, true},
		{"/inherit/old", false, false},
		{"/inheritonly", true, true},
		{"/inheritdeny", true, true},
		{"/dirinherit", true, false},
		{"/listonly", true, false},
		{"/inherit/new", true, false}, // the new 0600 file inherited the allow entry
		{"/dirinherit/new", false, false},
	} {
		fd, err := unix.Open(b+c.path, unix.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		acl, err1 := trust.HasACL(fd)
		dacl, err2 := trust.DirHasACL(fd)
		inh, err3 := trust.HasDefaultACL(fd)
		unix.Close(fd)
		if err1 != nil || err2 != nil || err3 != nil {
			t.Errorf("euid %d %s: %v %v %v", os.Geteuid(), c.path, err1, err2, err3)
			continue
		}
		if acl != c.acl || dacl != c.acl || inh != c.inherits {
			t.Errorf("euid %d %s: HasACL %v DirHasACL %v HasDefaultACL %v; want %v %v %v",
				os.Geteuid(), c.path, acl, dacl, inh, c.acl, c.acl, c.inherits)
		}
	}
}

// platformJudge for any caller: an entry that lets another account write a
// directory on the way, or the file, is refused under the caller's own policy
// as under root's; read and deny entries are not.
func TestDarwinACLJudgedForAnyCaller(t *testing.T) {
	b := callerTree(t)
	mkdirs(t, b, "w", "d", "p")
	for _, f := range []string{"/w/f", "/d/f", "/p/fw", "/p/fr"} {
		mkfile(t, b+f, 0o644)
	}
	chmodPlusA(t, "user:daemon allow add_file,delete_child", b+"/w")
	chmodPlusA(t, "user:daemon deny add_file", b+"/d")
	chmodPlusA(t, "user:daemon allow write", b+"/p/fw")
	chmodPlusA(t, "user:daemon allow read", b+"/p/fr")
	r, err := trust.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for p, refusedWant := range map[string]bool{"/w/f": true, "/p/fw": true, "/d/f": false, "/p/fr": false} {
		h, err := r.OpenFile(p, callerPolicy())
		switch {
		case refusedWant && (err == nil || !strings.Contains(err.Error(), "ACL that lets others write")):
			t.Errorf("euid %d %s: %v; want refused for its ACL", os.Geteuid(), p, err)
		case !refusedWant && err != nil:
			t.Errorf("euid %d %s (CONTROL): %v", os.Geteuid(), p, err)
		}
		if h != nil {
			h.Close()
		}
	}
}

// The user half's check of an execute-only binary under root's policy (sudo,
// 04511): it cannot open the file, so before this round it judged the
// fstatat result and no ACL. An entry that lets another account write the
// binary is refused now, readable or not; a deny entry is not.
func TestDarwinACLExecOnlyUnderRootPolicy(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin")
	for _, f := range []struct {
		name string
		mode uint32
	}{{"ok0111", 0o111}, {"acl0111", 0o111}, {"acl4511", 0o4511}, {"acl0755", 0o755}, {"deny0111", 0o111}, {"ok0700", 0o700}, {"acl0700", 0o700}} {
		tr.File("/usr/bin/"+f.name, "X", 0, 0, f.mode)
	}
	chmodPlusA(t, "user:daemon allow write", tr.Path("/usr/bin/acl0111"), tr.Path("/usr/bin/acl4511"), tr.Path("/usr/bin/acl0755"), tr.Path("/usr/bin/acl0700"))
	chmodPlusA(t, "user:daemon deny read", tr.Path("/usr/bin/deny0111"))
	expect := map[string]string{
		"/usr/bin/ok0111": "RESOLVED", "/usr/bin/deny0111": "RESOLVED",
		"/usr/bin/acl0111": "ACL that lets others write", "/usr/bin/acl4511": "ACL that lets others write",
		"/usr/bin/acl0755": "ACL that lets others write",
		// Only root may open these, so this caller cannot see an ACL: refused,
		// with one or without.
		"/usr/bin/ok0700": "its ACL cannot be checked", "/usr/bin/acl0700": "its ACL cannot be checked",
	}
	var paths []string
	for p := range expect {
		paths = append(paths, p)
	}
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperResolveMatrix", append([]string{tr.Root, "root"}, paths...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, p := range paths {
		if l := matrixLine(out, p); !strings.Contains(l, expect[p]) {
			t.Errorf("uid 1000 %s: got %q; want %q", p, l, expect[p])
		}
	}
}
