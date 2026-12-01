//go:build darwin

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

// command: macOS cannot exec a descriptor, so the file just judged is run by
// its path (only root can change it: every component passed the trust rule).
// macOS has no parent-death signal; the timeout still applies while this
// process lives.
func command(ctx context.Context, exe *trust.Handle) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe.HostPath())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

func nativeMagic(h [4]byte) bool {
	switch uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3]) {
	case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xbebafeca:
		return true
	}
	return false
}

// sanitizeFDs walks /dev/fd (macOS has no close_range), else every fd up to
// the open-file limit.
func sanitizeFDs() error {
	f, err := os.Open("/dev/fd")
	if err == nil {
		names, rerr := f.Readdirnames(-1)
		own := int(f.Fd())
		f.Close()
		if rerr == nil {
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
	}
	return markUpToLimit()
}

// maxWalk is the largest open-file limit markUpToLimit walks (a var so a test
// can lower it to verify the refusal).
var maxWalk uint64 = 1 << 20

func markUpToLimit() error {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return err
	}
	// A limit too large to walk is refused rather than walked part way (I-e).
	if rl.Cur > maxWalk {
		return errors.New("no /dev/fd, and an open-file limit too large to walk")
	}
	for fd := uint64(3); fd < rl.Cur; fd++ {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && !errors.Is(err, unix.EBADF) {
			return err
		}
	}
	return nil
}
