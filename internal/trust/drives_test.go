//go:build linux

package trust

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// The lines are from WSL 3.0.5, without what does not matter here.
const (
	mount9p       = `373 292 0:111 / /mnt/c rw,noatime - 9p C:\134 rw,aname=drvfs;path=C:\;uid=1000;gid=1000;metadata;umask=22;fmask=11;symlinkroot=/mnt/,cache=0x5,access=client,msize=65536,trans=fd,rfd=6,wfd=6`
	mountVirtiofs = `137 85 0:67 /1fcd5fc9-d1c6-4bba-90e2-b77b0b6a2a6f /mnt/c rw,noatime shared:27 - virtiofs drvfsa rw`
	mountWSL1     = `15 2 0:14 / /mnt/c rw,noatime - drvfs C:\134 rw,uid=1000,gid=1000,case=off`
	mountOthers   = `81 85 0:34 / /mnt/wsl rw,relatime shared:1 - tmpfs none rw
82 85 0:36 / /usr/lib/wsl/drivers ro,nosuid,nodev,noatime - 9p drivers ro,aname=drivers;fmask=222;dmask=222,cache=0x5,access=client,msize=65536,trans=fd,rfd=8,wfd=8
87 86 8:48 / /mnt/wslg/distro ro,relatime shared:3 - ext4 /dev/sdd rw,discard,errors=remount-ro,data=ordered
90 85 0:50 / /srv/share rw - 9p hostshare rw,trans=virtio
91 85 0:51 / /srv/vm rw - virtiofs share rw
nonsense`
)

func TestDrivesOfWindows(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		{"WSL 2", mountOthers + "\n" + mount9p + "\n", "/mnt/c"},
		{"WSL 2 with virtiofs", mountOthers + "\n" + mountVirtiofs, "/mnt/c"},
		{"WSL 1", mountWSL1, "/mnt/c"},
		{"a folder with a space", strings.Replace(mountWSL1, "/mnt/c", `/my\040drives/c`, 1), "/my drives/c"},
		{"no drive of Windows", mountOthers, ""},
		{"nothing", "", ""},
	} {
		if got := strings.Join(drivesIn(tc.text), " "); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// With the mount option metadata, a folder in which every account of Windows
// may write looks like the account's own.
func TestDriveOfWindowsIsNotTrusted(t *testing.T) {
	testfs.RequireRoot(t)
	for _, tc := range []struct {
		name, mounts string
		want         bool
	}{{"no WSL", mountOthers, true}, {"WSL", mount9p, false}} {
		tr := testfs.New(t)
		tr.Dirs("/proc", "/proc/self", "/mnt", "/usr", "/usr/bin")
		tr.File("/proc/self/mountinfo", tc.mounts, 0, 0, 0o444)
		tr.Dir("/mnt/c", testfs.UID, testfs.UserGID, 0o755)
		tr.Dir("/mnt/c/t", testfs.UID, testfs.UserGID, 0o755)
		tr.File("/mnt/c/t/npm", "#!/bin/sh\n", testfs.UID, testfs.UserGID, 0o755)
		tr.Dir("/mnt/cd", testfs.UID, testfs.UserGID, 0o755)
		tr.Link("/usr/bin/npm", "/mnt/c/t/npm", 0, 0)
		r, err := Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		for _, p := range []string{"/mnt/c", "/mnt/c/t", "/mnt/c/t/npm", "/usr/bin/npm"} {
			open := r.OpenDir
			if strings.HasSuffix(p, "npm") {
				open = r.OpenExec
			}
			h, err := open(p, User(testfs.UID))
			if err == nil {
				h.Close()
			}
			if (err == nil) != tc.want || err != nil && !strings.Contains(err.Error(), "on a drive of Windows") {
				t.Errorf("%s: %s: %v", tc.name, p, err)
			}
		}
		if h, err := r.OpenDir("/mnt/cd", User(testfs.UID)); err != nil {
			t.Errorf("%s: the folder beside it: %v", tc.name, err)
		} else {
			h.Close()
		}
	}
}

// What the names of a folder say must be what the lookup says.
func TestNotOnDrive(t *testing.T) {
	root := t.TempDir()
	for p, body := range map[string]string{
		"proc/self/mountinfo": mount9p, "mnt/c/bin/npm": "#!/bin/sh\n", "mnt/c/bin/Code.EXE": "MZ", "usr/bin/npm": "#!/bin/sh\n",
	} {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("bin", filepath.Join(root, "mnt/c/link")); err != nil {
		t.Fatal(err)
	}
	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for p, absent := range map[string]bool{
		"/mnt/c/bin/npm": false, "/mnt/c/bin/code.exe": false, "/mnt/c/bin/pnpm": true, "/mnt/c/none/npm": true, "/mnt/c/link/npm": false,
		"/mnt/c/link/pnpm": true, "/mnt/c/bin/npm/x": false, "/mnt/c": false, "/mnt/c/none": true, "/mnt/c/bin/../bin/pnpm": false, "/usr/bin/pnpm": false,
		"/mnt/c/PROGRA~1": false, "/mnt/c/PROGRA~1/npm": true,
	} {
		if got := r.notOnDrive(p); got != absent {
			t.Errorf("%s: %v, want %v", p, got, absent)
		}
		_, _, plain := r.Look(p)
		if _, err := r.lookFrom(p, 0, false); (err == nil) != (plain == nil) || errors.Is(err, fs.ErrNotExist) != errors.Is(plain, fs.ErrNotExist) {
			t.Errorf("%s: %v, and without the names %v", p, plain, err)
		}
	}
	// One reading: what comes later is not seen, so nothing is asked again. A
	// short name is in no list either, but Windows finds the file.
	for p, want := range map[string]bool{"/mnt/c/bin/pnpm": false, "/mnt/c/bin/ALONGF~1": true} {
		if err := os.WriteFile(filepath.Join(root, p), nil, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.Look(p); (err == nil) != want {
			t.Errorf("%s, not in the list: %v", p, err)
		}
	}
}
