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

// rootToolTree is Hatch's image in small: /opt/img is owned by nobody (its
// owner outside the id map reads as 65534) and so is all below it, a link
// included; /opt is root's.
func rootToolTree(t *testing.T) *testfs.Tree {
	tr := testfs.New(t)
	tr.Dirs("/opt")
	tr.Dir("/opt/img", 65534, 65534, 0o755)
	tr.Dir("/opt/img/bin", 65534, 65534, 0o755)
	tr.Dir("/opt/img/lib", 65534, 65534, 0o755)
	tr.File("/opt/img/lib/npm-cli.js", "#!/opt/img/bin/node\n", 65534, 65534, 0o755)
	tr.File("/opt/img/bin/node", "\x7fELF", 65534, 65534, 0o755)
	tr.Link("/opt/img/bin/npm", "../lib/npm-cli.js", 65534, 65534)
	return tr
}

// TestHelperRootToolReadOnly runs, as root, in a mount namespace of its own
// (its parent starts it with CLONE_NEWNS). When args[1] is "ro" it bind
// mounts args[0]/opt/img read-only over itself; then it judges each path in
// args[2:] under RootTool and Root and prints the answers.
func TestHelperRootToolReadOnly(t *testing.T) {
	args := testfs.ChildArgs(t)
	root, mode := args[0], args[1]
	img := root + "/opt/img"
	if mode == "ro" {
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
	}
	r, err := trust.Open(root)
	if err != nil {
		fmt.Printf("SETUP open: %v\n", err)
		return
	}
	defer r.Close()
	for _, p := range args[2:] {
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

// Decision 38: root runs a tool for --home-only when every component of its
// path, the links on the way and the file itself are root's and not writable
// by others, or sit on a read-only mount. Hatch's npm is owned by nobody on a
// read-only image: RootTool accepts it there, Root does not. CONTROL: the
// same tree, not mounted read-only, is refused by both; so is a file owned
// by someone else beside a read-only image (the rule is per component).
func TestRootToolAcceptsOnlyAReadOnlyMount(t *testing.T) {
	testfs.RequireRoot(t)
	run := func(tr *testfs.Tree, mode string, paths ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "/proc/self/exe", append([]string{"-test.run=^TestHelperRootToolReadOnly$", "-test.count=1", "--", tr.Root, mode}, paths...)...)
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
		return out
	}
	has := func(out, line string) bool { return strings.Contains(out, line) }

	tr := rootToolTree(t)
	tr.File("/opt/other", "\x7fELF", 1000, 1000, 0o755)
	ro := run(tr, "ro", "/opt/img/bin/npm", "/opt/img/bin/node", "/opt/other")
	t.Logf("read-only:\n%s", ro)
	for _, want := range []string{"RootTool /opt/img/bin/npm ok", "RootTool /opt/img/bin/node ok"} {
		if !has(ro, want+"\n") {
			t.Errorf("decision 38: on a read-only mount, want %q", want)
		}
	}
	for _, want := range []string{"Root /opt/img/bin/npm refused", "Root /opt/img/bin/node refused", "RootTool /opt/other refused", "Root /opt/other refused"} {
		if !has(ro, want) {
			t.Errorf("CONTROL: want %q", want)
		}
	}

	rw := run(rootToolTree(t), "rw", "/opt/img/bin/npm", "/opt/img/bin/node")
	t.Logf("read-write:\n%s", rw)
	for _, want := range []string{"RootTool /opt/img/bin/npm refused", "RootTool /opt/img/bin/node refused"} {
		if !has(rw, want) {
			t.Errorf("CONTROL: on a writable mount, want %q", want)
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
