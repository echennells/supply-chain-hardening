//go:build linux

package proc

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// command executes the judged descriptor itself: it becomes the child's fd 3
// and the kernel runs /proc/self/fd/3, so no path is looked up again.
func command(ctx context.Context, exe *trust.Handle) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{exe.File()}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:    true,            // a new session: no controlling terminal, its own process group
		Pdeathsig: syscall.SIGKILL, // never outlives this process
	}
	return cmd
}

func nativeMagic(h [4]byte) bool { return h == [4]byte{0x7f, 'E', 'L', 'F'} }

// sanitizeFDs: close_range(3, ~0, CLOSE_RANGE_CLOEXEC) (Linux 5.11+), else
// every fd listed in /proc/self/fd, else every fd up to the open-file limit.
func sanitizeFDs() error {
	err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) {
		return err
	}
	return markListed("/proc/self/fd")
}

func markListed(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return markUpToLimit()
	}
	names, err := f.Readdirnames(-1)
	own := int(f.Fd())
	f.Close()
	if err != nil {
		return markUpToLimit()
	}
	for _, n := range names {
		fd, err := strconv.Atoi(n)
		if err != nil || fd < 3 || fd == own {
			continue
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && !errors.Is(err, unix.EBADF) {
			return err
		}
	}
	return nil
}

func markUpToLimit() error {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return err
	}
	limit := rl.Cur
	if limit > 1<<20 {
		limit = 1 << 20
	}
	for fd := uint64(3); fd < limit; fd++ {
		unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
	}
	return nil
}
