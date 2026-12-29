//go:build linux || darwin

package testfs

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// givesAway: this account can make files that belong to others.
// Runner is the account whose files a test of this process can write.
const Runner = 0

func givesAway() bool { return os.Geteuid() == 0 }

// Scratch is /tmp. Where that is mounted nosuid, as on Debian 13 and Fedora, no
// program in it counts, so there it is /var/tmp.
var Scratch = func() string {
	var st syscall.Statfs_t
	if runtime.GOOS != "linux" || syscall.Statfs("/tmp", &st) != nil || int64(st.Flags)&2 == 0 {
		return "/tmp"
	}
	return "/var/tmp"
}()

// New makes a fake root under Scratch whose own ancestors other accounts can
// traverse (so a child running as UID can reach it).
func New(t testing.TB) *Tree {
	t.Helper()
	RequireRoot(t)
	if Scratch != "/tmp" {
		os.Setenv("TMPDIR", Scratch) // for t.TempDir. Not in a child, whose environment some tests compare
	}
	base, err := os.MkdirTemp(Scratch, "sch-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	must(t, os.Chmod(base, 0o755))
	tr := &Tree{t: t, Root: filepath.Join(base, "root")}
	must(t, os.Mkdir(tr.Root, 0o755))
	must(t, syscall.Chmod(tr.Root, 0o755))
	must(t, os.Lchown(tr.Root, 0, 0))
	return tr
}

// Path is the host path of fake-root path p ("/etc" -> <Root>/etc).
func (tr *Tree) Path(p string) string { return filepath.Join(tr.Root, p) }

// Dir makes a directory with this owner and mode (parents must exist).
func (tr *Tree) Dir(p string, uid, gid int, mode uint32) {
	tr.t.Helper()
	hp := tr.Path(p)
	if err := os.Mkdir(hp, 0o700); err != nil && !os.IsExist(err) {
		tr.t.Fatal(err)
	}
	must(tr.t, os.Lchown(hp, uid, gid))
	must(tr.t, syscall.Chmod(hp, mode))
}

// File writes a file with this owner and mode.
func (tr *Tree) File(p, content string, uid, gid int, mode uint32) {
	tr.t.Helper()
	hp := tr.Path(p)
	must(tr.t, os.WriteFile(hp, []byte(content), 0o600))
	must(tr.t, os.Lchown(hp, uid, gid))
	must(tr.t, syscall.Chmod(hp, mode))
}

// Link makes a symbolic link at p with this target and owner.
func (tr *Tree) Link(p, target string, uid, gid int) {
	tr.t.Helper()
	hp := tr.Path(p)
	must(tr.t, os.Symlink(target, hp))
	must(tr.t, os.Lchown(hp, uid, gid))
}

// FIFO makes a named pipe.
func (tr *Tree) FIFO(p string, uid, gid int, mode uint32) {
	tr.t.Helper()
	hp := tr.Path(p)
	must(tr.t, syscall.Mkfifo(hp, 0o600))
	must(tr.t, os.Lchown(hp, uid, gid))
	must(tr.t, syscall.Chmod(hp, mode))
}

// Stat lstats a fake-root path.
func (tr *Tree) Stat(p string) (*syscall.Stat_t, bool) {
	var st syscall.Stat_t
	if err := syscall.Lstat(tr.Path(p), &st); err != nil {
		return nil, false
	}
	return &st, true
}

// Snapshot records every path under the tree with its type, owner, mode,
// inode and content, so a test can assert that a refusal changed nothing.
func (tr *Tree) Snapshot() map[string]string {
	tr.t.Helper()
	out := map[string]string{}
	err := filepath.Walk(tr.Root, func(hp string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		rel, _ := filepath.Rel(tr.Root, hp)
		v := fi.Mode().String() + " " + itoa(int(st.Uid)) + ":" + itoa(int(st.Gid)) + " ino " + itoa(int(st.Ino)) + " n " + itoa(int(st.Nlink))
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			tgt, _ := os.Readlink(hp)
			v += " -> " + tgt
		case fi.Mode().IsRegular():
			b, _ := os.ReadFile(hp)
			v += " = " + string(b)
		}
		out["/"+rel] = v
		return nil
	})
	must(tr.t, err)
	return out
}

// RunAs runs one test of this test binary again, as uid:gid with no
// supplementary groups, in "/" with a clean environment, passing args after
// "--". The helper test calls ChildArgs to get them. Test-only: production
// code never switches users. On Linux the binary is /proc/self/exe; on macOS
// it must be where uid can reach it (CI puts test binaries in /tmp/sch-tests).
func RunAs(t testing.TB, uid, gid int, test string, args ...string) (string, error) {
	t.Helper()
	return RunAsGroups(t, uid, gid, []uint32{}, test, args...)
}

// RunAsGroups is RunAs with these supplementary groups.
func RunAsGroups(t testing.TB, uid, gid int, groups []uint32, test string, args ...string) (string, error) {
	t.Helper()
	exe := "/proc/self/exe"
	if runtime.GOOS != "linux" {
		var err error
		if exe, err = os.Executable(); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(exe, append([]string{"-test.run=^" + test + "$", "-test.count=1", "--"}, args...)...)
	cmd.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ChildArgs returns the args RunAs passed, and skips the test when it is not
// running as RunAs's child.
func ChildArgs(t testing.TB) []string {
	t.Helper()
	if os.Getenv("SCH_TEST_CHILD") != "1" {
		t.Skip("helper: runs only as testfs.RunAs's child")
	}
	return flag.Args()
}

// Account is someone whose read access Readers asks the kernel about.
type Account struct {
	Name     string
	UID, GID int
	Groups   []uint32
}

// Readers asks the kernel who can read each of paths: for each account, a
// child of this test binary running helper (a test that calls ReadersChild)
// opens each path and reads a byte. The answer per account is one '0' or '1'
// per path. An ACL counts as the kernel applies it.
func Readers(t testing.TB, helper string, accts []Account, paths []string) map[string]string {
	t.Helper()
	list, err := os.CreateTemp("/tmp", "sch-readers-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(list.Name())
	for _, p := range paths {
		list.WriteString(p + "\n")
	}
	list.Close()
	must(t, os.Chmod(list.Name(), 0o644))
	out := map[string]string{}
	for _, a := range accts {
		got, _ := RunAsGroups(t, a.UID, a.GID, a.Groups, helper, list.Name())
		i := strings.Index(got, "READERS ")
		if i < 0 {
			t.Fatalf("readers child %s: %s", a.Name, got)
		}
		line, _, _ := strings.Cut(got[i+len("READERS "):], "\n")
		if len(line) != len(paths) {
			t.Fatalf("readers child %s: %d answers for %d paths", a.Name, len(line), len(paths))
		}
		out[a.Name] = line
	}
	return out
}

// ReadersChild is Readers' helper test body.
func ReadersChild(t testing.TB) {
	args := ChildArgs(t)
	b, err := os.ReadFile(args[0])
	if err != nil {
		t.Fatal(err)
	}
	var ans strings.Builder
	for _, p := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		ok := byte('0')
		if f, err := os.Open(p); err == nil {
			if _, err := f.Read(make([]byte, 1)); err == nil {
				ok = '1'
			}
			f.Close()
		}
		ans.WriteByte(ok)
	}
	fmt.Println("READERS " + ans.String())
}
