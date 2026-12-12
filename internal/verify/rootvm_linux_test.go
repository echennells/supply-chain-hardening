//go:build linux

package verify

import (
	"context"
	"fmt"
	"os"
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
// args: tree root, mode, PATH, "home-only" or "plain", then NAME=value pairs
// root's environment holds. mode is "rw" (no mount), "ro" (bind /opt/img
// read-only over itself), "home-mount" (bind HOME over itself: HOME is a
// mount), "below" (bind /opt/img at HOME/.config: a mount below HOME), or
// "below-escaped" (a tmpfs at a directory below HOME whose name holds a
// space, a tab, a newline and a backslash, which /proc/self/mountinfo
// writes as octal escapes). It runs sch verify's checks as root and prints
// each tool run, the first child environment, and the npm rows.
func TestHelperRootHomeOnlyVerify(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, mode, path, flag := args[0], args[1], args[2], args[3]
	img, home := treeRoot+"/opt/img", treeRoot+"/root"
	steps := []error{unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")}
	switch mode {
	case "ro":
		steps = append(steps, unix.Mount(img, img, "", unix.MS_BIND, ""), unix.Mount("", img, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""))
	case "home-mount":
		steps = append(steps, unix.Mount(home, home, "", unix.MS_BIND, ""))
	case "below":
		steps = append(steps, unix.Mkdir(home+"/.config", 0o700), unix.Mount(img, home+"/.config", "", unix.MS_BIND, ""))
	case "below-escaped":
		steps = append(steps, unix.Mkdir(home+"/"+escapedName, 0o700), unix.Mount("tmpfs", home+"/"+escapedName, "tmpfs", 0, "mode=0755"))
	}
	for _, err := range steps {
		if err != nil {
			fmt.Printf("SETUP mount %s: %v\n", mode, err)
			return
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

// Decision 38 (Muse, 2026-12-11), as decisions 40, 44 and 46 amend it: as
// root, sch verify --home-only checks HOME and runs the tools that pass the
// root tool rule. Without --home-only root runs no tool (the CONTROL "plain"
// case). Decision 40: a read-only mount counts for nothing, so Hatch's
// nobody-owned image, which round 1 ran on a read-only mount, is not run,
// read-only or not. Here the test runs in a namespace whose map gives 65534
// a number (a rootless container) or in the initial namespace: either way
// decision 44 cannot place 65534 outside a map. Decision 41: each row sch
// cannot confirm is a GAP that says why, names who can change the tool when
// sch knows, and never tells root to run sch as someone else (review
// AVM2-3); a missing ~/.npmrc stays a config gap (review AVM1-4). Root's
// environment names no Corepack cache (review AVM1-1). Decision 46: no tool
// runs while a mount sits below HOME, and the rows name it; HOME being a
// mount itself is fine.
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
	const fix = "what would settle it: that part root's and not writable by group or others"
	nobody := []string{"/opt/img can be changed by its owner, uid 65534, not only by root", fix}
	if !initialUserNS(t) {
		nobody = []string{"sch could not establish that only root can change /opt/img, so it does not run it as root (decisions 38, 44)", "also gives 65534 a number of its own"}
	}
	for _, o := range []string{"ro", "rw"} {
		out := run(hatchTree(t, 65534), o, hatchPath, "home-only")
		notRun("Hatch's nobody-owned image, "+o+" (round 1 ran it read-only)", out, nobody...)
		if strings.Contains(out, "as yourself") {
			t.Errorf("review AVM2-3: root is told to run sch as someone else")
		}
	}

	tr := hatchTree(t, 0)
	tr.File("/usr/local/bin/node", "\x7fELF", 1000, 1000, 0o755)
	notRun("CONTROL env finds someone else's node first", run(tr, "rw", "/usr/local/bin:"+hatchPath, "home-only"),
		"runs /usr/local/bin/node from PATH", "can be changed by its owner, uid 1000", fix)

	// Decision 46 (review AVM2-4): a mount below HOME, named in the rows,
	// its octal escapes decoded; CONTROL HOME itself a mount (Hatch's home
	// is a btrfs mount).
	below := hatchTree(t, 0)
	notRun("decision 46: a bind mount below HOME", run(below, "below", hatchPath, "home-only"),
		"as root, sch runs no tool while a mount sits below HOME (decision 46): the mount table shows "+trust.Quote(below.Root+"/root/.config"))
	esc := hatchTree(t, 0)
	notRun("decision 46: a mount below HOME whose name mountinfo escapes", run(esc, "below-escaped", hatchPath, "home-only"),
		"the mount table shows "+trust.Quote(esc.Root+"/root/"+escapedName))
	hm := run(hatchTree(t, 0), "home-mount", hatchPath, "home-only")
	t.Logf("CONTROL HOME a mount:\n%s", hm)
	if !strings.Contains(hm, npmRan) || strings.Contains(hm, "decision 46") {
		t.Errorf("CONTROL decision 46: with HOME itself a mount, npm was not run")
	}

	homeTr := hatchTree(t, 0)
	homeTr.Dir("/root", 1000, 1000, 0o700) // HOME is not root's
	notRun("CONTROL HOME not root's", run(homeTr, "rw", hatchPath, "home-only"), "HOME passes root's rule")

	plain := run(hatchTree(t, 0), "rw", hatchPath, "plain")
	t.Logf("CONTROL plain:\n%s", plain)
	if strings.Contains(plain, "RAN ") || !strings.Contains(plain, "ROW root zero-exec mode") {
		t.Errorf("CONTROL: without --home-only root ran a tool or left decision 1's mode")
	}
}

// escapedName is a directory name /proc/self/mountinfo escapes: a space, a
// tab, a newline and a backslash.
const escapedName = "my dir\tx\ny\\z"

// initialUserNS: is this test in the initial user namespace (its uid map
// the identity)?
func initialUserNS(t *testing.T) bool {
	b, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(b))
	return len(f) == 3 && f[0] == "0" && f[1] == "0" && f[2] == "4294967295"
}

func envLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "ENV ") {
			return l
		}
	}
	return ""
}
