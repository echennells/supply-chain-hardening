//go:build linux

package safefs

import (
	"os"
	"runtime"
	"testing"
	"unsafe"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// A kernel without renameat2, as in WSL 1. A filter of this one answers so, on
// a thread that ends with the test.
func TestCanRename(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	top, err := r.OpenDir("/", trust.User(unix.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer top.Close()
	if err := CanRename(top); err != nil {
		t.Errorf("this kernel has it: %v", err)
	}

	var filtered, without error
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread is not used again
		filter := []unix.SockFilter{
			{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS}, // the number of the call
			{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_RENAMEAT2},
			{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
			{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
		}
		prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
		if filtered = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); filtered == nil {
			filtered = unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0)
		}
		without = CanRename(top)
	}()
	<-done
	if filtered != nil {
		t.Skipf("no filter here: %v", filtered)
	}
	if without == nil {
		t.Error("a kernel without renameat2 is not noticed")
	}
}
