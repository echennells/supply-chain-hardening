//go:build linux

package verify

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// hatchTree is the Hatch VM (Muse, 2026-12-11) in small: root is the only
// user; npm is a link, owned by nobody, on a read-only image, to a script
// run by `#!/usr/bin/env node`, and node is beside it.
func hatchTree(t *testing.T) *testfs.Tree {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr/bin", "/usr/local/bin", "/opt")
	tr.Dir("/root", 0, 0, 0o700)
	tr.File("/usr/bin/env", "\x7fELF", 0, 0, 0o755)
	tr.Dir("/opt/img", 65534, 65534, 0o755)
	tr.Dir("/opt/img/bin", 65534, 65534, 0o755)
	tr.Dir("/opt/img/lib", 65534, 65534, 0o755)
	tr.File("/opt/img/lib/npm-cli.js", "#!/usr/bin/env node\n", 65534, 65534, 0o755)
	tr.Link("/opt/img/bin/npm", "../lib/npm-cli.js", 65534, 65534)
	tr.File("/opt/img/bin/node", "\x7fELF", 65534, 65534, 0o755)
	return tr
}

// TestHelperRootHomeOnlyVerify runs, as root, in a mount namespace of its own.
// args: tree root, "ro" or "rw" (bind /opt/img read-only over itself), PATH,
// "home-only" or "plain". It runs sch verify's checks as root and prints
// each tool run, the first child environment, and the npm rows.
func TestHelperRootHomeOnlyVerify(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, mode, path, flag := args[0], args[1], args[2], args[3]
	img := treeRoot + "/opt/img"
	if mode == "ro" {
		for _, err := range []error{
			unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""),
			unix.Mount(img, img, "", unix.MS_BIND, ""),
			unix.Mount("", img, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""),
		} {
			if err != nil {
				fmt.Printf("SETUP mount: %v\n", err)
				return
			}
		}
	}
	r, err := trust.Open(treeRoot)
	if err != nil {
		fmt.Printf("SETUP open: %v\n", err)
		return
	}
	defer r.Close()
	envShown := false
	stub := func(bin string, env []string, args ...string) (string, bool) {
		fmt.Printf("RAN %s %s\n", strings.TrimPrefix(bin, treeRoot), strings.Join(args, " "))
		if !envShown {
			envShown = true
			fmt.Printf("ENV %s\n", strings.ReplaceAll(strings.Join(env, " "), treeRoot, ""))
		}
		if strings.HasSuffix(bin, "/npm-cli.js") && len(args) == 1 && args[0] == "--version" {
			return "10.9.4\n", true
		}
		return "", true
	}
	opts := Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0, Now: fixedNow,
		Env: map[string]string{"PATH": path}, RunToolFn: stub}
	if flag == "home-only" {
		opts.RootHomeOnly, opts.Policy, opts.Home = true, trust.RootCallerReadOnly(), "/root"
	}
	rep := Run(opts)
	for _, row := range rep.Rows {
		if strings.HasPrefix(row.Protection, "npm ") || row.Protection == "root zero-exec mode" {
			fmt.Printf("ROW %s | %s | %s\n", row.Protection, row.Status, row.Detail)
		}
	}
}

// Decision 38 (Muse, 2026-12-11): as root, sch verify --home-only checks HOME
// and runs the tools that pass the root tool rule. On 0460de3 there was no
// --home-only, and root ran no tool (the CONTROL "plain" case is that run).
// Each other CONTROL differs from the first case in one thing the rule
// judges, and in each npm is not run and its rows say why it could not be
// checked.
func TestRootHomeOnlyVerifyRunsOnlyRuleTools(t *testing.T) {
	testfs.RequireRoot(t)
	run := func(tr *testfs.Tree, args ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "/proc/self/exe", append([]string{"-test.run=^TestHelperRootHomeOnlyVerify$", "-test.count=1", "--", tr.Root}, args...)...)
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
	const hatchPath = "/opt/img/bin:/usr/bin"
	npmRan := "RAN /opt/img/lib/npm-cli.js --version\n"

	// Hatch: npm and node are nobody's, on a read-only image.
	out := run(hatchTree(t), "ro", hatchPath, "home-only")
	t.Logf("hatch:\n%s", out)
	if !strings.Contains(out, npmRan) {
		t.Errorf("decision 38: npm on a read-only image was not run")
	}
	if strings.Contains(out, "could not be checked") || strings.Contains(out, "root zero-exec mode") || strings.Contains(out, "npm on this shell's PATH") {
		t.Errorf("decision 38: npm rows not checked")
	}
	// The environment a root child gets: only directories that pass the
	// rule, PYTHONNOUSERSITE, and no Corepack cache below a HOME the rule
	// refuses.
	for _, want := range []string{" PATH=/opt/img/bin:/usr/bin:/usr/local/bin ", " HOME=/root ", " PYTHONNOUSERSITE=1", " COREPACK_HOME=/dev/null/corepack ", " COREPACK_ENABLE_NETWORK=0 "} {
		if env := envLine(out); !strings.Contains(env+" ", want) {
			t.Errorf("child env lacks %q: %s", want, env)
		}
	}

	notRun := func(name, out, why string) {
		t.Helper()
		t.Logf("%s:\n%s", name, out)
		if strings.Contains(out, "RAN /opt/img") {
			t.Errorf("%s: npm was run", name)
		}
		if !strings.Contains(out, "ROW npm lifecycle scripts blocked | WEAK | could not be checked: ") || !strings.Contains(out, why) {
			t.Errorf("%s: npm row does not say it could not be checked, %q", name, why)
		}
	}
	notRun("CONTROL image writable", run(hatchTree(t), "rw", hatchPath, "home-only"), "(decision 38); /opt/img/bin/npm does not: /opt/img: not owned by root")

	tr := hatchTree(t)
	tr.File("/usr/local/bin/node", "\x7fELF", 1000, 1000, 0o755)
	notRun("CONTROL env finds someone else's node first", run(tr, "ro", "/usr/local/bin:"+hatchPath, "home-only"), "runs /usr/local/bin/node from PATH")

	homeTr := hatchTree(t)
	homeTr.Dir("/root", 1000, 1000, 0o700) // HOME is not root's
	notRun("CONTROL HOME not root's", run(homeTr, "ro", hatchPath, "home-only"), "HOME passes root's rule")

	plain := run(hatchTree(t), "ro", hatchPath, "plain")
	t.Logf("CONTROL plain:\n%s", plain)
	if strings.Contains(plain, "RAN ") || !strings.Contains(plain, "ROW root zero-exec mode") {
		t.Errorf("CONTROL: without --home-only root ran a tool or left decision 1's mode")
	}
}

func envLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "ENV ") {
			return l
		}
	}
	return ""
}
