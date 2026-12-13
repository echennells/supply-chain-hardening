//go:build linux

package verify

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Decision 56, in Hatch's HOME shape: root of a user namespace whose map
// gives 65534 a number, HOME root's, setgid and writable by its group, the
// group reading as 65534. That group may be one outside the map (Hatch's,
// "outside") or the namespace's own group 65534 ("nogroup"); fstat shows
// the same for both, and only a chown tells them apart, which the read-only
// commands do not make (decision 21). So every command refuses to run tools
// with either HOME: verify's tool rows are GAPs naming the HOME rule's
// section, apply's and preflight's probe (probe.RunRootHomeOnly) runs none
// and says why. Root's own files keep decision 17: apply's walk asks the
// kernel and accepts only "outside"; verify shows HOME as not confirmed
// (WEAK, naming its section). CONTROL "own": HOME root's 0700 in the same
// namespace, and the root-owned npm is run.
func TestRootHomeOnlyHatchHome(t *testing.T) {
	testfs.RequireRoot(t)
	if tree := os.Getenv("SCH_VH_TREE"); tree != "" {
		hatchHomeChild(t, tree, os.Getenv("SCH_VH_CASE"))
		return
	}
	const in = testfs.NSRoot
	build := func(group int, mode uint32) *testfs.Tree {
		tr := testfs.New(t)
		if err := os.Lchown(tr.Root, in, in); err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{"/etc", "/usr", "/usr/bin", "/usr/local", "/usr/local/bin", "/opt", "/opt/img", "/opt/img/bin", "/opt/img/lib"} {
			tr.Dir(d, in, in, 0o755)
		}
		tr.File("/usr/bin/env", "\x7fELF", in, in, 0o755)
		tr.File("/opt/img/lib/npm-cli.js", "#!/usr/bin/env node\n", in, in, 0o755)
		tr.Link("/opt/img/bin/npm", "../lib/npm-cli.js", in, in)
		tr.File("/opt/img/bin/node", "\x7fELF", in, in, 0o755)
		tr.Dir("/root", in, group, mode)
		tr.File("/root/.npmrc", "ignore-scripts=true\n", in, in, 0o600)
		return tr
	}
	run := func(c string, tr *testfs.Tree) string {
		t.Helper()
		out, err := testfs.RunInUserNamespaceAs(t, "TestRootHomeOnlyHatchHome", testfs.NSCred{}, "SCH_VH_TREE="+tr.Root, "SCH_VH_CASE="+c)
		t.Logf("%s:\n%s", c, out)
		if err != nil || !strings.Contains(out, "--- PASS: TestRootHomeOnlyHatchHome") || strings.Contains(out, "SETUP ") {
			t.Fatalf("%s, as root of a user namespace: %v", c, err)
		}
		return out
	}
	const homeRule = "as root, sch runs tools only when HOME and every directory above it are root's and not writable by group or others"
	for _, c := range []struct {
		name     string
		group    int
		applyOwn string // apply's walk of HOME for root's own files
	}{
		{"outside", testfs.NSOutside, "OWN RootCaller ok"},
		{"nogroup", testfs.NSNobody, "OWN RootCaller refused"},
	} {
		out := run(c.name, build(c.group, 0o2770))
		if strings.Contains(out, "RAN ") {
			t.Errorf("%s: a tool was run with a HOME its group may write", c.name)
		}
		for _, w := range []string{
			"ROW npm age gate | GAP | toolchain | ",
			"HOMECHECK " + homeRule,
			"PROBE no tool was run as root, so no tool's version is known: " + homeRule,
			"ROW outside-idmap home group | WEAK | ",
			"OWN RootCallerReadOnly ok",
			c.applyOwn,
		} {
			if !strings.Contains(out, w) {
				t.Errorf("%s: want %q", c.name, w)
			}
		}
		explains(t, c.name, out, "npm age gate", docHome)
		explains(t, c.name, out, "outside-idmap home group", docHomeGroup)
	}
	own := run("own", build(in, 0o700))
	if !strings.Contains(own, "RAN /opt/img/lib/npm-cli.js --version") || !strings.Contains(own, "HOMECHECK ok") || strings.Contains(own, "FOOTER") {
		t.Errorf("CONTROL: with HOME root's alone the root-owned npm was not run, or a row was not confirmed")
	}
}

func hatchHomeChild(t *testing.T, tree, which string) {
	m, _ := os.ReadFile("/proc/self/gid_map")
	fmt.Printf("%s: gid_map %q\n", which, m)
	r, err := trust.Open(tree)
	if err != nil {
		fmt.Printf("SETUP open: %v\n", err)
		return
	}
	defer r.Close()
	stub := func(bin string, env []string, args ...string) (string, bool) {
		fmt.Printf("RAN %s %s\n", strings.TrimPrefix(bin, tree), strings.Join(args, " "))
		if strings.HasSuffix(bin, "/npm-cli.js") && len(args) == 1 && args[0] == "--version" {
			return "10.9.4\n", true
		}
		return "", true
	}
	rep := Run(Options{Resolver: r, Allow: root.DefaultAllowlist(), Policy: trust.RootCallerReadOnly(), EUID: 0, Now: fixedNow,
		Env: map[string]string{"PATH": "/opt/img/bin:/usr/bin"}, RunToolFn: stub, RootHomeOnly: true, Home: "/root"})
	printRows(rep)
	if err := probe.RootHomeCheck(r, "/root"); err != nil {
		fmt.Printf("HOMECHECK %v\n", err)
		// apply's and preflight's probe: it returns before running anything.
		for _, n := range probe.RunRootHomeOnly(r, trust.RootCaller(), "/root").NotRun {
			fmt.Printf("PROBE %s\n", n)
		}
	} else {
		fmt.Println("HOMECHECK ok")
	}
	// Root's own files: preflight's walk, then apply's, which asks the kernel.
	for _, p := range []struct {
		name string
		pol  trust.Policy
	}{{"RootCallerReadOnly", trust.RootCallerReadOnly()}, {"RootCaller", trust.RootCaller()}} {
		rr, err := trust.Open(tree)
		if err != nil {
			fmt.Printf("SETUP open: %v\n", err)
			return
		}
		h, err := rr.OpenDir("/root", p.pol)
		if err == nil {
			h.Close()
			fmt.Printf("OWN %s ok\n", p.name)
		} else {
			fmt.Printf("OWN %s refused: %v\n", p.name, err)
		}
		rr.Close()
	}
}
