//go:build linux

package trust_test

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// rootToolTree is Hatch's image in small, as round 1 had it: /opt/img is
// owned by nobody and so is all below it, a link included; /opt is root's.
// /opt/rootimg is the same, root's.
func rootToolTree(t *testing.T) *testfs.Tree {
	tr := testfs.New(t)
	tr.Dirs("/opt")
	tr.Dir("/opt/img", 65534, 65534, 0o755)
	tr.Dir("/opt/img/bin", 65534, 65534, 0o755)
	tr.Dir("/opt/img/lib", 65534, 65534, 0o755)
	tr.File("/opt/img/lib/npm-cli.js", "#!/opt/img/bin/node\n", 65534, 65534, 0o755)
	tr.File("/opt/img/bin/node", "\x7fELF", 65534, 65534, 0o755)
	tr.Link("/opt/img/bin/npm", "../lib/npm-cli.js", 65534, 65534)
	tr.Dir("/opt/rootimg", 0, 0, 0o755)
	tr.File("/opt/rootimg/tool", "\x7fELF", 0, 0, 0o755)
	return tr
}

// TestHelperRootToolReadOnly runs, as root, in a mount namespace of its own
// (its parent starts it with CLONE_NEWNS). It bind mounts args[0]/opt
// read-only over itself; then it judges each path in args[1:] under
// RootTool and Root and prints the answers.
func TestHelperRootToolReadOnly(t *testing.T) {
	args := testfs.ChildArgs(t)
	root := args[0]
	img := root + "/opt"
	for _, m := range []struct {
		what string
		err  error
	}{
		{"private", unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")},
		{"bind", unix.Mount(img, img, "", unix.MS_BIND, "")},
		{"ro", unix.Mount("", img, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, "")},
	} {
		if m.err != nil {
			fmt.Printf("SETUP %s: %v\n", m.what, m.err)
			return
		}
	}
	r, err := trust.Open(root)
	if err != nil {
		fmt.Printf("SETUP open: %v\n", err)
		return
	}
	defer r.Close()
	for _, p := range args[1:] {
		for _, pol := range []struct {
			name string
			p    trust.Policy
		}{{"RootTool", trust.RootTool()}, {"Root", trust.Root()}} {
			h, err := r.OpenExec(p, pol.p)
			if err == nil {
				h.Close()
				fmt.Printf("%s %s ok\n", pol.name, p)
			} else {
				fmt.Printf("%s %s refused: %v\n", pol.name, p, err)
			}
		}
	}
}

// Decision 40 (review AVM1-1), kept by decision 44: a read-only mount counts
// for nothing. Anyone may make one (udisks, a FUSE image, a bind in a
// namespace of their own), with any owner on its files, so root's tool rule
// does not take one as root's. Round 1 accepted Hatch's nobody-owned npm
// here. Here 65534 is either an account (the initial namespace) or a number
// the map gives (a rootless container), so decision 44 does not hold either.
// CONTROL: a root-owned tool on the same read-only mount passes.
func TestRootToolTakesNoReadOnlyMount(t *testing.T) {
	testfs.RequireRoot(t)
	tr := rootToolTree(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestHelperRootToolReadOnly$", "-test.count=1", "--", tr.Root, "/opt/img/bin/npm", "/opt/img/bin/node", "/opt/rootimg/tool")
	c.Env = []string{"SCH_TEST_CHILD=1", "PATH=/usr/bin:/bin"}
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	b, err := c.CombinedOutput()
	if err != nil && strings.Contains(err.Error(), "operation not permitted") {
		t.Skipf("no mount namespace here: %v", err)
	}
	out := string(b)
	if err != nil || strings.Contains(out, "SETUP ") {
		t.Fatalf("child: %v\n%s", err, out)
	}
	t.Logf("read-only:\n%s", out)
	for _, want := range []string{"RootTool /opt/img/bin/npm refused", "RootTool /opt/img/bin/node refused", "Root /opt/img/bin/npm refused"} {
		if !strings.Contains(out, want) {
			t.Errorf("decision 40: want %q", want)
		}
	}
	for _, want := range []string{"RootTool /opt/rootimg/tool ok\n", "Root /opt/rootimg/tool ok\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("CONTROL: want %q", want)
		}
	}
}

// RootTool never takes decision 17's exception and is not RootCaller: a
// directory writable by its group is refused whatever its group.
func TestRootToolIsNotRootCaller(t *testing.T) {
	testfs.RequireRoot(t)
	tr := testfs.New(t)
	tr.Dir("/opt", 0, 65534, 0o2775)
	tr.File("/opt/tool", "\x7fELF", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if h, err := r.OpenExec("/opt/tool", trust.RootTool()); err == nil {
		h.Close()
		t.Errorf("RootTool accepted a tool below a group-writable directory")
	}
	if !trust.RootTool().IsRootTool() || trust.Root().IsRootTool() || trust.RootCaller().IsRootTool() {
		t.Errorf("IsRootTool is wrong")
	}
}
