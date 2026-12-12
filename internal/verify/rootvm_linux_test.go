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
// user; npm is a link, owned by nobody (owner), to a script run by
// `#!/usr/bin/env node`, and node is beside it. With owner 0 it is the same
// image, root's.
func hatchTree(t *testing.T, owner int) *testfs.Tree {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/usr/bin", "/usr/local/bin", "/opt")
	tr.Dir("/root", 0, 0, 0o700)
	tr.File("/usr/bin/env", "\x7fELF", 0, 0, 0o755)
	tr.Dir("/opt/img", owner, owner, 0o755)
	tr.Dir("/opt/img/bin", owner, owner, 0o755)
	tr.Dir("/opt/img/lib", owner, owner, 0o755)
	tr.File("/opt/img/lib/npm-cli.js", "#!/usr/bin/env node\n", owner, owner, 0o755)
	tr.Link("/opt/img/bin/npm", "../lib/npm-cli.js", owner, owner)
	tr.File("/opt/img/bin/node", "\x7fELF", owner, owner, 0o755)
	return tr
}

// TestHelperRootHomeOnlyVerify runs, as root, in a mount namespace of its own.
// args: tree root, "ro" or "rw" (bind /opt/img read-only over itself), PATH,
// "home-only" or "plain", then NAME=value pairs root's environment holds. It
// runs sch verify's checks as root and prints each tool run, the first
// child environment, and the npm rows.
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
	env := map[string]string{"PATH": path}
	for _, kv := range args[4:] {
		k, v, _ := strings.Cut(kv, "=")
		env[k] = v
	}
	opts := Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.Root(), EUID: 0, Now: fixedNow,
		Env: env, RunToolFn: stub}
	if flag == "home-only" {
		opts.RootHomeOnly, opts.Policy, opts.Home = true, trust.RootCallerReadOnly(), "/root"
	}
	rep := Run(opts)
	for i, row := range rep.Rows {
		if strings.HasPrefix(row.Protection, "npm ") || row.Protection == "root zero-exec mode" {
			fmt.Printf("ROW %s | %s | %s | %s\n", row.Protection, row.Status, rep.meta[i].class, row.Detail)
		}
	}
}

// Decision 38 (Muse, 2026-12-11), as decision 40 amends it: as root, sch
// verify --home-only checks HOME and runs the tools that pass the root tool
// rule. Without --home-only root runs no tool (the CONTROL "plain" case).
// Decision 40: a read-only mount counts for nothing, so Hatch's nobody-owned
// image, which round 1 ran on a read-only mount, is not run, read-only or
// not; and verify, which is read-only (decision 21), never asks the kernel
// whether an owner is outside the namespace. Decision 41: each row sch
// cannot confirm is a GAP that names who can change the tool and what to
// do; a missing ~/.npmrc stays a config gap (review AVM1-4). Root's
// environment names no Corepack cache (review AVM1-1).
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

	// A root-owned image: npm is run. Root's environment names a Corepack
	// cache and an XDG cache someone else made; neither reaches the child.
	rootImg := hatchTree(t, 0)
	rootImg.Dir("/home", 0, 0, 0o755)
	rootImg.Dir("/home/m", 1000, 1000, 0o755)
	rootImg.Dir("/home/m/cp", 1000, 1000, 0o755)
	out := run(rootImg, "rw", hatchPath, "home-only", "COREPACK_HOME=/home/m/cp", "XDG_CACHE_HOME=/home/m", "XDG_CONFIG_HOME=/root/.config")
	t.Logf("root image:\n%s", out)
	if !strings.Contains(out, npmRan) {
		t.Errorf("decision 38: a root-owned npm was not run")
	}
	if strings.Contains(out, "cannot confirm") || strings.Contains(out, "root zero-exec mode") || strings.Contains(out, "npm on this shell's PATH") {
		t.Errorf("decision 38: npm rows not checked")
	}
	env := envLine(out)
	for _, want := range []string{" PATH=/opt/img/bin:/usr/bin:/usr/local/bin ", " HOME=/root ", " PYTHONNOUSERSITE=1", " COREPACK_HOME=/dev/null/corepack ", " COREPACK_ENABLE_NETWORK=0 "} {
		if !strings.Contains(env+" ", want) {
			t.Errorf("child env lacks %q: %s", want, env)
		}
	}
	for _, bad := range []string{"/home/m", "XDG_"} {
		if strings.Contains(env, bad) {
			t.Errorf("decision 40: root's environment gave the child %q: %s", bad, env)
		}
	}

	notRun := func(name, out string, why ...string) {
		t.Helper()
		t.Logf("%s:\n%s", name, out)
		if strings.Contains(out, "RAN /opt/img") {
			t.Errorf("%s: npm was run", name)
		}
		for _, w := range append([]string{"ROW npm lifecycle scripts blocked | GAP | config | ~/.npmrc missing ignore-scripts=true; also, ", "ROW npm age gate | GAP | toolchain | "}, why...) {
			if !strings.Contains(out, w) {
				t.Errorf("%s: npm rows do not say %q", name, w)
			}
		}
	}
	const fix = "install it root-owned, or run sch verify as yourself"
	notRun("Hatch's nobody-owned image on a read-only mount (round 1 ran it)", run(hatchTree(t, 65534), "ro", hatchPath, "home-only"),
		"/opt/img can be changed by its owner, uid 65534, not only by root", fix)
	notRun("CONTROL nobody-owned image, writable", run(hatchTree(t, 65534), "rw", hatchPath, "home-only"),
		"/opt/img can be changed by its owner, uid 65534, not only by root", fix)

	tr := hatchTree(t, 0)
	tr.File("/usr/local/bin/node", "\x7fELF", 1000, 1000, 0o755)
	notRun("CONTROL env finds someone else's node first", run(tr, "rw", "/usr/local/bin:"+hatchPath, "home-only"),
		"runs /usr/local/bin/node from PATH", "can be changed by its owner, uid 1000", fix)

	homeTr := hatchTree(t, 0)
	homeTr.Dir("/root", 1000, 1000, 0o700) // HOME is not root's
	notRun("CONTROL HOME not root's", run(homeTr, "rw", hatchPath, "home-only"), "HOME passes root's rule")

	plain := run(hatchTree(t, 0), "rw", hatchPath, "plain")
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
