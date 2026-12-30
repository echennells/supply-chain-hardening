package trust

import (
	"errors"
	"regexp"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

const walkDirFlags = unix.O_PATH

// addOnlyOnWay: any account may add a folder to C:\ and a file or folder to
// C:\ProgramData, and may change none that is there. So such a folder may lie
// on the way to an entry, which is judged itself. Nothing is written into one.
const addOnlyOnWay = true

const systemName = "the system"

// notInShell finds what means something to a shell of Windows between quotes, and
// letters that sch does not print.
var notInShell = regexp.MustCompile("[^ -~]|[\"$%!`]")

func accountName(uid int) string {
	if uid == unix.Self {
		return "you"
	}
	return "another account"
}

func ownerNote(path, kind string, owner int64, mode uint32) string {
	if owner == unix.NoOwners {
		return kind + " on a drive without permissions, as FAT32 and exFAT are, where every account can change everything. sch keeps settings only on a drive that has them, such as NTFS or ReFS"
	}
	who := "another account"
	switch owner {
	case 0:
		who = systemName
	case unix.Self:
		who = "you"
	}
	note := kind + " of " + who
	if mode&0o022 != 0 {
		note += ", which other accounts can change"
		p := unix.Native(path)
		if strings.HasSuffix(p, `\`) {
			p += "." // cmd.exe takes \" for a quote that is part of the name
		}
		if !notInShell.MatchString(p) {
			note += `; to see them: icacls "` + p + `"`
		}
	}
	return note
}

// displayed is s as Windows writes it, where s is a path of sch.
func displayed(s string) string { return unix.Native(s) }

// quoteDisplayed puts a path with spaces in quotes and leaves its backslashes.
func quoteDisplayed(s string) (string, bool) {
	quotes := false
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] >= 0x7f || s[i] == '"' {
			return "", false
		}
		quotes = quotes || s[i] == ' '
	}
	switch {
	case s == "" || !strings.Contains(s, `\`) && quotes:
		return "", false
	case quotes:
		return `"` + s + `"`, true
	}
	return s, true
}

func trueName(fd int, name string) string { return unix.TrueName(fd, name) }

func executable(path string, info Info) bool { return info.IsRegular() && unix.Program(path) }

func checkExecLeaf(curfd int, name, path string, p Policy) error {
	fd, err := unix.Openat(curfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return lookupError(path, err)
	}
	defer unix.Close(fd)
	got, err := statJudge(frame{fd: fd, path: path}, p)
	if err != nil {
		return err
	}
	return checkExecFD(fd, path, got)
}

// readLinkFD reads the owner and the target of a link through one handle.
func readLinkFD(dirfd int, name, path string) (string, Info, error) {
	if dirfd == unix.Root { // a letter made with subst
		var st unix.Stat_t
		if err := unix.Fstatat(dirfd, name, &st, 0); err != nil {
			return "", Info{}, lookupError(path, err)
		}
		target := unix.DriveTarget(name)
		if !strings.HasPrefix(target, "/") {
			return "", Info{}, failed(path, "leads to a place that is on no drive, such as another machine", unix.ENOTSUP)
		}
		return target, StatInfo(&st), nil
	}
	fd, err := unix.Openat(dirfd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", Info{}, lookupError(path, err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", Info{}, failed(path, "cannot be examined", err)
	}
	info := StatInfo(&st)
	if !info.IsLink() {
		return "", info, refuse(path, "changed while being checked", info)
	}
	buf := make([]byte, maxLinkTarget+1)
	n, err := unix.Readlinkat(fd, "", buf)
	if err != nil {
		return "", info, lookupError(path, err)
	}
	return linkTarget(path, buf, n, info)
}

// The access list is in the mode already (sys.Fstat).
func (Policy) platformJudge(fd int, path string, info Info) error { return nil }

// HasACL is about a list that a rewrite would lose. A rewrite keeps it on
// Windows (sys.KeepRights).
func HasACL(fd int) (bool, error) { return false, nil }

func DirHasACL(fd int) (bool, error) { return false, nil }

func HasDefaultACL(fd int) (bool, error) { return false, nil }

func onNosuidMount(fd int) (bool, error) { return false, nil }

func platformGroupOutsideIDMapReadOnly(fd int, info Info) bool { return false }

func platformGroupOutsideIDMap(fd int, info Info) bool { return false }

func statCtime(fd int) (int64, int64, bool) { return 0, 0, false }

func GroupMayBeOutsideIDMap(gid uint32) bool { return false }

// PrivateGroup: Windows has no such group.
func PrivateGroup(r *Resolver, uid, gid int) (Policy, error) {
	return User(uid), errors.New("accounts have no group of their own on Windows")
}

// mountInfo is for WSL.
func mountInfo(rootfd int) string { return "" }
