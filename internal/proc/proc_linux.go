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
	// ENOSYS/EINVAL: before Linux 5.11; EPERM: a seccomp filter that does not
	// know close_range. The fallbacks below do the same job.
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EPERM) {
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

// markUpToLimit marks every fd below the open-file limit. A limit too large
// to walk is refused rather than walked part way (I-e).
func markUpToLimit() error {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return err
	}
	if rl.Cur > maxWalk {
		return errors.New("no close_range, no /proc/self/fd, and an open-file limit too large to walk")
	}
	for fd := uint64(3); fd < rl.Cur; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && !errors.Is(err, unix.EBADF) {
			return err
		}
	}
	return nil
}

// maxWalk is the largest open-file limit markUpToLimit walks (a var so a test
// can lower it to verify the refusal).
var maxWalk uint64 = 1 << 20
