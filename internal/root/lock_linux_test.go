//go:build linux

package root

// R3-2 on Linux: an unprivileged account has no way to hold a lock that blocks
// root-apply (O_PATH descriptors cannot flock, /proc reopen is refused). Run as
// root; fake roots only (rule 2.5).

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

func errnoName(err error) string {
	if err == nil {
		return "OK"
	}
	if e, ok := err.(syscall.Errno); ok {
		return unix.ErrnoName(e)
	}
	return err.Error()
}

// TestHelperLockUnpriv runs as uid 1000. It tries every way an unprivileged
// account has to get a lock-capable descriptor on .lock, or to hold a lock
// root-apply would conflict with, then holds what it got until released.
// args: lock, recordDir, procFdPath, linkDest, ready, release
func TestHelperLockUnpriv(t *testing.T) {
	a := testfs.ChildArgs(t)
	lock, dir, procFd, linkDest, ready, release := a[0], a[1], a[2], a[3], a[4], a[5]
	var held []int
	try := func(label string, flags int, path string) int {
		fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0)
		fmt.Printf("LOCKTRY uid=%d %s open=%s\n", os.Getuid(), label, errnoName(err))
		if err != nil {
			return -1
		}
		return fd
	}
	try("O_RDONLY(.lock)", unix.O_RDONLY, lock)
	try("O_WRONLY(.lock)", unix.O_WRONLY, lock)
	try("O_RDONLY|O_NONBLOCK(.lock)", unix.O_RDONLY|unix.O_NONBLOCK, lock)
	if fd := try("O_PATH(.lock)", unix.O_PATH, lock); fd >= 0 {
		fmt.Printf("LOCKTRY flock(O_PATH,LOCK_SH)=%s\n", errnoName(unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)))
		fmt.Printf("LOCKTRY flock(O_PATH,LOCK_EX)=%s\n", errnoName(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)))
		lk := unix.Flock_t{Type: unix.F_RDLCK, Whence: 0}
		fmt.Printf("LOCKTRY fcntl(O_PATH,F_SETLK)=%s\n", errnoName(unix.FcntlFlock(uintptr(fd), unix.F_SETLK, &lk)))
		fmt.Printf("LOCKTRY fcntl(O_PATH,F_OFD_SETLK)=%s\n", errnoName(unix.FcntlFlock(uintptr(fd), unix.F_OFD_SETLK, &lk)))
		// Reopen through the O_PATH descriptor's magic link.
		_, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		fmt.Printf("LOCKTRY reopen(/proc/self/fd/<O_PATH>)=%s\n", errnoName(err))
		held = append(held, fd)
	}
	try("O_RDONLY(root holder's /proc/<pid>/fd/N)", unix.O_RDONLY, procFd)
	fmt.Printf("LOCKTRY link(.lock, user dir)=%s\n", errnoName(unix.Link(lock, linkDest)))
	if fd := try("O_RDONLY(record dir)", unix.O_RDONLY|unix.O_DIRECTORY, dir); fd >= 0 {
		fmt.Printf("LOCKTRY flock(record dir,LOCK_EX)=%s\n", errnoName(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)))
		held = append(held, fd)
	}
	if rec := filepath.Join(dir, RecordName); true {
		if fd := try("O_RDONLY(record.json)", unix.O_RDONLY, rec); fd >= 0 {
			fmt.Printf("LOCKTRY flock(record.json,LOCK_EX)=%s\n", errnoName(unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)))
			held = append(held, fd)
		}
	}
	os.WriteFile(ready, []byte("ready\n"), 0o644)
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(release); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, fd := range held {
		unix.Close(fd)
	}
}

// No unprivileged avenue to a conflicting lock on Linux (review 4's
// TestPoC4LockUnprivilegedAvenues, R3-2). Root (this
// process) holds LOCK_EX on .lock as a running root-apply would, uid 1000
// tries everything; then uid 1000 holds LOCK_EX on the directory and a lock on
// record.json while root applies.
func TestLockUnprivilegedAvenues(t *testing.T) {
	tr, ex := hostTree(t)
	o := Options{ReleaseAgeHours: 48, EnvLayer: true}
	want(t, ex.Apply(context.Background(), o, Facts{}), "created", "created", "updated")
	userDir := filepath.Join(filepath.Dir(tr.Root), "userdir") // same filesystem as the tree
	if err := os.Mkdir(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chown(userDir, testfs.UID, testfs.UserGID)
	syncDir := filepath.Join(filepath.Dir(tr.Root), "sync")
	os.Mkdir(syncDir, 0o777)
	os.Chmod(syncDir, 0o777)
	ready, release := filepath.Join(syncDir, "ready"), filepath.Join(syncDir, "release")

	rootFd, err := unix.Open(tr.Path(lockAbs), unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(rootFd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	procFd := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), rootFd)
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestHelperLockUnpriv$", "-test.count=1", "--",
		tr.Path(lockAbs), tr.Path(RecordDir), procFd, filepath.Join(userDir, "lock-link"), ready, release)
	cmd.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: testfs.UID, Gid: testfs.UserGID, Groups: []uint32{}}}
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Root's own lock released: root-apply must now succeed although uid 1000
	// still holds everything it could get.
	unix.Close(rootFd)
	os.Remove(tr.Path(envLayerPath))
	rs := ex.Apply(context.Background(), o, Facts{})
	t.Logf("root-apply while uid 1000 holds its descriptors: %q", outcomes(rs))
	os.WriteFile(release, []byte("go\n"), 0o644)
	cmd.Wait()
	var all []string
	for l := range lines {
		all = append(all, l)
		t.Log(l)
	}
	out := strings.Join(all, "\n")
	for _, w := range []string{
		"O_RDONLY(.lock) open=EACCES", "O_WRONLY(.lock) open=EACCES",
		"flock(O_PATH,LOCK_SH)=EBADF", "flock(O_PATH,LOCK_EX)=EBADF",
		"fcntl(O_PATH,F_SETLK)=EBADF", "fcntl(O_PATH,F_OFD_SETLK)=EBADF",
		"reopen(/proc/self/fd/<O_PATH>)=EACCES",
		"O_RDONLY(root holder's /proc/<pid>/fd/N) open=EACCES",
		"flock(record dir,LOCK_EX)=OK",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("expected %q in helper output", w)
		}
	}
	want(t, rs, "created", "unchanged", "updated")
	b, _ := os.ReadFile("/proc/sys/fs/protected_hardlinks")
	t.Logf("fs.protected_hardlinks=%s (link() result above depends on it)", strings.TrimSpace(string(b)))
}
