package testfs

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"golang.org/x/sys/windows"
)

// On Windows an administrator can make files that belong to others, which is
// what these trees need. Root's files belong to the system there, those of UID
// to the account that runs the tests, and those of any other number to an
// account that does not exist. The bits of a mode become an access list.
// internal/sys reads both back. A group is an account that does not exist, too.

var givesAway = sync.OnceValue(func() bool {
	var token windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	name, err := windows.UTF16PtrFromString("SeRestorePrivilege")
	if err != nil {
		return false
	}
	set := windows.Tokenprivileges{PrivilegeCount: 1}
	set.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if windows.LookupPrivilegeValue(nil, name, &set.Privileges[0].Luid) != nil || windows.AdjustTokenPrivileges(token, false, &set, 0, nil, nil) != nil {
		return false
	}
	// It says "done" for a privilege that the account does not have, too.
	dir, err := os.MkdirTemp("", "sch-test-")
	if err != nil {
		return false
	}
	defer os.Remove(dir)
	return give(dir, 0, 0, 0o700) == nil
})

// Runner is the account whose files a test of this process can write: sch on
// Windows never works as the system.
const Runner = UID

var Scratch = os.TempDir()

// New makes a fake root. The folders above it are not looked at.
func New(t testing.TB) *Tree {
	t.Helper()
	RequireRoot(t)
	base, err := os.MkdirTemp(Scratch, "sch-test-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(base) })
	tr := &Tree{t: t, Root: unix.FromNative(filepath.Join(base, "root"))}
	must(t, os.Mkdir(tr.Path("/"), 0o755))
	must(t, give(tr.Path("/"), 0, 0, 0o755))
	return tr
}

// Path is the host path of fake-root path p, as Windows writes it.
func (tr *Tree) Path(p string) string {
	hp := filepath.Join(unix.Native(tr.Root), p)
	if Ending != "" {
		if _, err := os.Lstat(hp); err != nil {
			if _, err := os.Lstat(hp + Ending); err == nil {
				return hp + Ending
			}
		}
	}
	return hp
}

// Ending is what the name of a program gets that a test makes as on Unix, for a
// package whose tests look for programs as a shell does. Windows starts none
// without one.
var Ending string

func who(uid int) string {
	switch uid {
	case 0:
		return "SY"
	case UID:
		if own, err := unix.SID(); err == nil {
			return own
		}
	}
	return fmt.Sprintf("S-1-5-21-1-1-1-%d", uid)
}

// open opens the entry itself, link or not.
func open(hp string, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(hp)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// give sets the owner and the access list that stand for uid, gid and mode.
func give(hp string, uid, gid int, mode uint32) error {
	fi, err := os.Lstat(hp)
	if err != nil {
		return err
	}
	list := "(A;;FA;;;SY)(A;;FA;;;BA)"
	if uid != 0 {
		list += "(A;;FA;;;" + who(uid) + ")"
	}
	for _, c := range []struct {
		bits uint32
		sid  string
	}{{mode >> 3, fmt.Sprintf("S-1-5-21-2-2-2-%d", gid)}, {mode, "WD"}} {
		var mask uint32
		if c.bits&4 != 0 {
			mask |= windows.FILE_GENERIC_READ
		}
		if c.bits&1 != 0 {
			mask |= windows.FILE_GENERIC_EXECUTE
		}
		switch {
		case c.bits&2 == 0:
		case fi.IsDir() && mode&0o1000 != 0:
			mask |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA // what is there stays
		case fi.IsDir():
			mask |= windows.FILE_GENERIC_WRITE | 0x40 // FILE_DELETE_CHILD
		default:
			mask |= windows.FILE_GENERIC_WRITE
		}
		if mask != 0 {
			list += fmt.Sprintf("(A;;%#x;;;%s)", mask, c.sid)
		}
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + who(uid) + "D:P" + list)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	h, err := open(hp, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, acl, nil)
}

// Dir makes a directory with this owner and mode (parents must exist).
func (tr *Tree) Dir(p string, uid, gid int, mode uint32) {
	tr.t.Helper()
	hp := tr.Path(p)
	if err := os.Mkdir(hp, 0o700); err != nil && !os.IsExist(err) {
		tr.t.Fatal(err)
	}
	must(tr.t, give(hp, uid, gid, mode))
}

// File writes a file with this owner and mode.
func (tr *Tree) File(p, content string, uid, gid int, mode uint32) {
	tr.t.Helper()
	if mode&0o111 != 0 && path.Ext(p) == "" {
		p += Ending
	}
	hp := tr.Path(p)
	must(tr.t, os.WriteFile(hp, []byte(content), 0o600))
	must(tr.t, give(hp, uid, gid, mode))
}

// Link makes a symbolic link at p with this target and owner. A full path would name
// a drive of the machine, so the link gets the way from its own folder to that place.
func (tr *Tree) Link(p, target string, uid, gid int) {
	tr.t.Helper()
	if strings.HasPrefix(target, "/") {
		rel, err := filepath.Rel(tr.Path(path.Dir(p)), tr.Path(target))
		must(tr.t, err)
		target = rel
	}
	if full := tr.Path(path.Join(path.Dir(p), filepath.ToSlash(target))); Ending != "" && strings.HasSuffix(full, Ending) {
		target = strings.TrimSuffix(target, Ending) + Ending
		if path.Ext(p) == "" {
			p += Ending
		}
	}
	hp := tr.Path(p)
	must(tr.t, os.Symlink(filepath.FromSlash(target), hp))
	must(tr.t, give(hp, uid, gid, 0o755)) // others who may write a link can lead it elsewhere
}

// FIFO makes a named pipe.
func (tr *Tree) FIFO(p string, uid, gid int, mode uint32) {
	tr.t.Helper()
	tr.t.Skip("no folder on Windows holds a named pipe")
}

// Stat is what sch sees of a fake-root path, itself and not where it leads.
func (tr *Tree) Stat(p string) (*unix.Stat_t, bool) {
	h, err := open(tr.Path(p), windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL)
	if err != nil {
		return nil, false
	}
	defer windows.CloseHandle(h)
	var st unix.Stat_t
	if err := unix.Fstat(int(h), &st); err != nil {
		return nil, false
	}
	return &st, true
}

// Snapshot records every path under the tree with its type, number, marks, owner,
// access list and content, so a test can assert that a refusal changed nothing.
func (tr *Tree) Snapshot() map[string]string {
	tr.t.Helper()
	out := map[string]string{}
	root := tr.Path("/")
	must(tr.t, filepath.WalkDir(root, func(hp string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		v, err := about(hp)
		if err != nil {
			return err
		}
		if e.Type().IsRegular() {
			b, err := os.ReadFile(hp)
			if err != nil {
				return err
			}
			v += " = " + string(b)
		} else if target, err := os.Readlink(hp); err == nil {
			v += " -> " + target
		}
		rel, _ := filepath.Rel(root, hp)
		out["/"+filepath.ToSlash(rel)] = v
		return nil
	}))
	return out
}

func about(hp string) (string, error) {
	h, err := open(hp, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		return "", err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%#x ino %x:%x n %d %s", bi.FileAttributes, bi.FileIndexHigh, bi.FileIndexLow, bi.NumberOfLinks, sd), nil
}

// RunAs and Readers start this program as somebody else, for which Windows wants
// a password.
func RunAs(t testing.TB, uid, gid int, test string, args ...string) (string, error) {
	t.Helper()
	t.Skip("no program is started as another account on Windows")
	return "", nil
}

func RunAsGroups(t testing.TB, uid, gid int, groups []uint32, test string, args ...string) (string, error) {
	t.Helper()
	return RunAs(t, uid, gid, test, args...)
}

// ChildArgs belongs to RunAs.
func ChildArgs(t testing.TB) []string {
	t.Helper()
	t.Skip("helper: runs only as testfs.RunAs's child")
	return nil
}

type Account struct {
	Name     string
	UID, GID int
	Groups   []uint32
}

func Readers(t testing.TB, helper string, accts []Account, paths []string) map[string]string {
	RunAs(t, 0, 0, helper)
	return nil
}

func ReadersChild(t testing.TB) { ChildArgs(t) }
