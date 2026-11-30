//go:build linux || darwin

package plan

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/runas"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const u = testfs.UID

var userOwner = &Owner{UID: u, GID: testfs.UserGID}

const schPath = "/usr/local/libexec/supply-chain-hardening/sch"

// systemTree is a fake root laid out like a host: the allowlisted
// directories, a trusted sch binary, a user's home.
func systemTree(t *testing.T) *testfs.Tree {
	tr := testfs.New(t)
	tr.Dirs("/etc/profile.d", "/etc/cron.daily", "/usr/local/bin", "/usr/bin", "/usr/local/libexec/supply-chain-hardening", "/var/lib")
	tr.File("/etc/shadow", "root:secret", 0, 42, 0o640)
	tr.File(schPath, "SCH-BINARY-v1", 0, 0, 0o755)
	tr.Dir("/home", 0, 0, 0o755)
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	return tr
}

func rootExec(t *testing.T, tr *testfs.Tree) *Executor {
	t.Helper()
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return &Executor{Resolver: r, Allow: DefaultAllowlist(), EUID: 0, EGID: 0}
}

func apply(t *testing.T, ex *Executor, steps ...Step) []Result {
	t.Helper()
	for i := range steps {
		if err := steps[i].Validate(); err != nil {
			t.Fatalf("test step %d invalid: %v", i+1, err)
		}
	}
	return ex.Apply(&Plan{Schema: Schema, Steps: steps})
}

func wantOutcomes(t *testing.T, rs []Result, want ...string) {
	t.Helper()
	if len(rs) != len(want) {
		t.Fatalf("%d results; want %d", len(rs), len(want))
	}
	for i, r := range rs {
		if r.Index != i+1 {
			t.Errorf("result %d has index %d", i+1, r.Index)
		}
		w := want[i]
		if detail, ok := strings.CutPrefix(w, "refused:"); ok {
			if r.Outcome != Refused || !strings.Contains(r.Detail, detail) {
				t.Errorf("step %d %s %s: %s %q; want refused containing %q", i+1, r.Op, r.Dest, r.Outcome, r.Detail, detail)
			}
		} else if r.Outcome != w {
			t.Errorf("step %d %s %s: %s %q; want %s", i+1, r.Op, r.Dest, r.Outcome, r.Detail, w)
		}
	}
}

func wf(dest, content string, o *Owner, mode string) Step {
	return Step{Op: WriteFile, Dest: dest, Content: str(content), Owner: o, Mode: mode, Reason: "test"}
}

func TestRootExecutorRefusesWhatIsNotAllowlisted(t *testing.T) {
	tr := systemTree(t)
	ex := rootExec(t, tr)
	before := tr.Snapshot()
	rs := apply(t, ex,
		wf("/etc/shadow", "x", rootOwner, "0644"),
		wf("/etc/cron.daily/evil", "x", rootOwner, "0755"),
		wf("/etc/profile.d/other.sh", "x", rootOwner, "0644"),
		wf("/home/u/.bashrc", "x", rootOwner, "0644"),
		wf("/usr/local/bin/npm", "x", rootOwner, "0755"),
		Step{Op: MoveAside, Dest: "/etc/pip.conf", Owner: rootOwner, Reason: "wrong op"},
		Step{Op: InstallWrapper, Dest: "/usr/local/bin/bash", Target: schPath, Owner: rootOwner, Mode: "0755", Reason: "not a tool"},
		Step{Op: EnsureDir, Dest: "/etc/cron.d", Owner: rootOwner, Mode: "0755", Reason: "not allowed"},
		wf("/etc/pip.conf", "x", &Owner{UID: 0, GID: testfs.UserGID}, "0644"),
		Step{Op: MergeNpmrc, Dest: "/etc/npmrc", Content: str("a=1\n"), Owner: rootOwner, Mode: "0644", Reason: "stub"},
	)
	wantOutcomes(t, rs,
		"refused:not on the root allowlist", "refused:not on the root allowlist", "refused:not on the root allowlist",
		"refused:not on the root allowlist", "refused:not on the root allowlist", "refused:not on the root allowlist",
		"refused:not on the root allowlist", "refused:not on the root allowlist",
		"refused:a root step must be owned by 0:0", "refused:merge_npmrc is not implemented",
	)
	tr.SameSnapshot(before)
	// An unclean dest never gets past Validate (Parse refuses the whole plan),
	// and the executor checks again for a plan built in memory.
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{
		{Op: WriteFile, Dest: "/etc/profile.d/../cron.daily/x", Content: str("x"), Owner: rootOwner, Mode: "0644", Reason: "r"},
		{Op: WriteFile, Dest: "/etc//pip.conf", Content: str("x"), Owner: rootOwner, Mode: "0644", Reason: "r"},
	}})
	wantOutcomes(t, rs, "refused:not a clean path", "refused:not a clean path")
	tr.SameSnapshot(before)

	// CONTROL: the allowlisted versions apply.
	rs = apply(t, ex,
		wf("/etc/pip.conf", "[global]\n", rootOwner, "0644"),
		wf("/etc/profile.d/supply-chain-hardening.sh", "# env\n", rootOwner, "0644"),
		Step{Op: EnsureDir, Dest: "/etc/uv", Owner: rootOwner, Mode: "0755", Reason: "r"},
		wf("/etc/uv/uv.toml", "x", rootOwner, "0644"),
	)
	wantOutcomes(t, rs, "created", "created", "created", "created")
	if got, _ := tr.Read("/etc/uv/uv.toml"); got != "x" {
		t.Fatal("uv.toml not written")
	}
}

// The heart of the root step: a dest whose string is on the allowlist but
// whose directory, or the entry itself, leads somewhere else is refused.
func TestRootExecutorRefusesWhatResolvesElsewhere(t *testing.T) {
	type tc struct {
		name  string
		setup func(tr *testfs.Tree)
		step  Step
		want  string
	}
	wrapperStep := Step{Op: InstallWrapper, Dest: "/usr/local/bin/npm", Target: schPath, Owner: rootOwner, Mode: "0755", Reason: "r"}
	cases := []tc{
		{"root-owned link to another root dir", func(tr *testfs.Tree) {
			os.Remove(tr.Path("/etc/profile.d"))
			tr.Link("/etc/profile.d", "cron.daily", 0, 0)
		}, wf("/etc/profile.d/supply-chain-hardening.sh", "x", rootOwner, "0644"), `resolves to /etc/cron.daily`},
		{"bin dir is a root-owned link elsewhere", func(tr *testfs.Tree) {
			os.Remove(tr.Path("/usr/local/bin"))
			tr.Link("/usr/local/bin", "/etc/cron.daily", 0, 0)
		}, wrapperStep, `resolves to /etc/cron.daily`},
		{"user-owned link on the way", func(tr *testfs.Tree) {
			tr.Dir("/home/u/uv", u, u, 0o755)
			tr.Link("/etc/uv", "/home/u/uv", u, u)
		}, wf("/etc/uv/uv.toml", "x", rootOwner, "0644"), "a link not owned by root"},
		{"world-writable dir behind a root link", func(tr *testfs.Tree) {
			tr.Dir("/tmp", 0, 0, 0o1777)
			tr.Dir("/tmp/x", 0, 0, 0o755)
			os.Remove(tr.Path("/usr/local/libexec/supply-chain-hardening/sch"))
			os.Remove(tr.Path("/usr/local/libexec/supply-chain-hardening"))
			tr.Link("/usr/local/libexec/supply-chain-hardening", "/tmp/x", 0, 0)
		}, wf("/usr/local/libexec/supply-chain-hardening/record-extra", "x", rootOwner, "0644"), "writable by others"},
		{"dest is a root link to /etc/shadow", func(tr *testfs.Tree) {
			tr.Link("/etc/pip.conf", "/etc/shadow", 0, 0)
		}, func() Step {
			s := wf("/etc/pip.conf", "x", rootOwner, "0644")
			s.Replace = hexsum("root:secret") // even naming the content behind the link
			return s
		}(), "exists and is a symbolic link"},
		{"dest is a link to a directory", func(tr *testfs.Tree) {
			tr.Link("/etc/pip.conf", "cron.daily", 0, 0)
		}, wf("/etc/pip.conf", "x", rootOwner, "0644"), "exists and is a symbolic link"},
		{"E1: -real is a link to a directory", func(tr *testfs.Tree) {
			tr.File("/usr/local/bin/npm", "npm", 0, 0, 0o755)
			tr.Link("/usr/local/bin/npm-real", "/etc/cron.daily", 0, 0)
		}, Step{Op: MoveAside, Dest: "/usr/local/bin/npm", Owner: rootOwner, Reason: "r"}, "npm-real: exists and is a symbolic link"},
		{"group-writable allowlisted dir", func(tr *testfs.Tree) {
			tr.Dir("/etc/profile.d", 0, testfs.UserGID, 0o775)
		}, wf("/etc/profile.d/supply-chain-hardening.sh", "x", rootOwner, "0644"), "writable by group"},
		{"allowlisted dir owned by a user", func(tr *testfs.Tree) {
			tr.Dir("/usr/bin", u, u, 0o755)
		}, Step{Op: InstallWrapper, Dest: "/usr/bin/pip", Target: schPath, Owner: rootOwner, Mode: "0755", Reason: "r"}, "not owned by root"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := systemTree(t)
			c.setup(tr)
			before := tr.Snapshot()
			rs := apply(t, rootExec(t, tr), c.step)
			wantOutcomes(t, rs, "refused:"+c.want)
			tr.SameSnapshot(before)
			// Dry-run refuses the same way.
			ex := rootExec(t, tr)
			ex.DryRun = true
			wantOutcomes(t, apply(t, ex, c.step), "refused:"+c.want)
		})
	}
	// CONTROL: each step applies on a clean tree.
	tr := systemTree(t)
	tr.File("/usr/local/bin/npm", "npm", 0, 0, 0o755)
	tr.Dirs("/etc/uv")
	ex := rootExec(t, tr)
	rs := apply(t, ex,
		wf("/etc/profile.d/supply-chain-hardening.sh", "x", rootOwner, "0644"),
		wf("/etc/uv/uv.toml", "x", rootOwner, "0644"),
		wf("/usr/local/libexec/supply-chain-hardening/record-extra", "x", rootOwner, "0644"),
		wf("/etc/pip.conf", "x", rootOwner, "0644"),
		Step{Op: MoveAside, Dest: "/usr/local/bin/npm", Owner: rootOwner, Reason: "r"},
		wrapperStep,
		Step{Op: InstallWrapper, Dest: "/usr/bin/pip", Target: schPath, Owner: rootOwner, Mode: "0755", Reason: "r"},
	)
	wantOutcomes(t, rs, "created", "created", "created", "created", "moved", "created", "created")
	if len(tr.Entries("/etc/cron.daily")) != 0 {
		t.Fatal("cron.daily touched")
	}
}

// install_wrapper copies only a trusted binary (rule 1.7), read through its handle.
func TestInstallWrapper(t *testing.T) {
	tr := systemTree(t)
	tr.File("/home/u/sch", "USER-BYTES", u, u, 0o755)
	tr.Dir("/opt", 0, 0, 0o777)
	tr.File("/opt/sch", "ROOT-FILE-IN-OPEN-DIR", 0, 0, 0o755)
	tr.Link("/usr/local/libexec/sch-userlink", "/home/u/sch", 0, 0)
	ex := rootExec(t, tr)
	step := func(target string) Step {
		return Step{Op: InstallWrapper, Dest: "/usr/local/bin/npm", Target: target, Owner: rootOwner, Mode: "0755", Reason: "r"}
	}
	before := tr.Snapshot()
	rs := apply(t, ex, step("/home/u/sch"), step("/opt/sch"), step("/usr/local/libexec/sch-userlink"), step("/etc/missing"))
	wantOutcomes(t, rs, "refused:untrusted target", "refused:untrusted target", "refused:untrusted target", "refused:does not exist")
	tr.SameSnapshot(before)
	// CONTROL: the trusted binary is copied, 0755 root; again: unchanged.
	wantOutcomes(t, apply(t, ex, step(schPath)), "created")
	if got, _ := tr.Read("/usr/local/bin/npm"); got != "SCH-BINARY-v1" {
		t.Fatalf("wrapper = %q", got)
	}
	st, _ := tr.Stat("/usr/local/bin/npm")
	if st.Uid != 0 || uint32(st.Mode)&0o7777 != 0o755 {
		t.Fatalf("wrapper owner %d mode %o", st.Uid, st.Mode)
	}
	wantOutcomes(t, apply(t, ex, step(schPath)), "unchanged")
	// A new sch: refused unless the plan names the old one as ours.
	tr.File(schPath, "SCH-BINARY-v2", 0, 0, 0o755)
	wantOutcomes(t, apply(t, ex, step(schPath)), "refused:exists and is not our earlier version")
	s := step(schPath)
	s.Replace = hexsum("SCH-BINARY-v1")
	wantOutcomes(t, apply(t, ex, s), "replaced")
}

// A dry run reports steps inside a directory an earlier step would make; the
// allowlist still applies to them, and nothing changes.
func TestDryRunFollowsDirectoriesItWouldMake(t *testing.T) {
	tr := systemTree(t)
	ex := rootExec(t, tr)
	ex.DryRun = true
	before := tr.Snapshot()
	rs := apply(t, ex,
		Step{Op: EnsureDir, Dest: "/etc/uv", Owner: rootOwner, Mode: "0755", Reason: "r"},
		wf("/etc/uv/uv.toml", "x", rootOwner, "0644"),
		wf("/etc/uv/other", "x", rootOwner, "0644"),
		Step{Op: EnsureDir, Dest: "/etc/containers", Owner: rootOwner, Mode: "0755", Reason: "r"},
		wf("/etc/containers/policy.json", "{}", rootOwner, "0644"),
	)
	wantOutcomes(t, rs, "would create", "would create", "refused:not on the root allowlist", "would create", "would create")
	tr.SameSnapshot(before)
	// The same plan for real, then a dry run of it: all unchanged.
	ex.DryRun = false
	rs = apply(t, ex, rs2steps(t)...)
	wantOutcomes(t, rs, "created", "created")
	ex.DryRun = true
	wantOutcomes(t, apply(t, ex, rs2steps(t)...), "unchanged", "unchanged")
}

func rs2steps(t *testing.T) []Step {
	return []Step{
		{Op: EnsureDir, Dest: "/etc/uv", Owner: rootOwner, Mode: "0755", Reason: "r"},
		wf("/etc/uv/uv.toml", "x", rootOwner, "0644"),
	}
}

func TestUserStepsWithoutRunnerAreRefused(t *testing.T) {
	tr := systemTree(t)
	ex := rootExec(t, tr)
	before := tr.Snapshot()
	rs := apply(t, ex, wf("/home/u/.npmrc", "a=1", userOwner, "0600"))
	wantOutcomes(t, rs, "refused:no way to run steps as uid 1000")
	tr.SameSnapshot(before)
	// A runner that answers the wrong number of results is not believed.
	ex.RunUser = func(int, []Step) ([]Result, error) { return nil, nil }
	wantOutcomes(t, apply(t, ex, wf("/home/u/.npmrc", "a=1", userOwner, "0600")), "refused:answered 0 results for 1 steps")
	tr.SameSnapshot(before)
}

// End to end: root applies a mixed plan; the user's steps run in a child that
// really is uid 1000, so the user's files are made by the user (no chown is
// asked for), and the child cannot touch what only root could.
func TestRootDelegatesUserStepsToTheUser(t *testing.T) {
	tr := systemTree(t)
	tr.Dir("/home/n", testfs.Nobody, testfs.Nobody, 0o755)
	tr.Link("/home/u/.yarnrc.yml", "/home/n/f", testfs.Nobody, testfs.Nobody)
	ex := rootExec(t, tr)
	cred := runas.Cred{UID: u, GID: testfs.UserGID, Groups: []uint32{testfs.UserGID}, Name: "u", Home: "/home/u"}
	calls := 0
	ex.RunUser = func(uid int, steps []Step) ([]Result, error) {
		calls++
		if uid != u {
			t.Fatalf("runner asked for uid %d", uid)
		}
		return RunUserSteps(context.Background(), cred, tr.Root, steps, ex.DryRun)
	}
	plan := []Step{
		wf("/etc/pip.conf", "root's", rootOwner, "0644"),
		{Op: EnsureDir, Dest: "/home/u/.config", Owner: userOwner, Mode: "0755", Reason: "r"},
		{Op: EnsureDir, Dest: "/home/u/.config/pip", Owner: userOwner, Mode: "0700", Reason: "r"},
		wf("/home/u/.config/pip/pip.conf", "user's", userOwner, "0600"),
		wf("/etc/profile.d/supply-chain-hardening.sh", "x", rootOwner, "0644"),
		wf("/etc/created-by-user", "x", userOwner, "0644"),  // a root dir: only root could
		wf("/home/n/x", "x", userOwner, "0644"),             // another account's dir
		wf("/home/u/.yarnrc.yml/x", "x", userOwner, "0644"), // another account's link
		Step{Op: MergeNpmrc, Dest: "/home/u/.npmrc", Content: str("a=1\n"), Owner: userOwner, Mode: "0600", Reason: "r"},
	}
	// Dry run first: nothing changes. Steps inside a directory an earlier step
	// would make are reported as they would go.
	ex.DryRun = true
	before := tr.Snapshot()
	rs := apply(t, ex, plan...)
	wantOutcomes(t, rs, "would create", "would create", "would create", "would create",
		"would create", "would create", "refused:owned by neither root nor uid 1000",
		"refused:a link owned by neither root nor uid 1000", "refused:merge_npmrc is not implemented")
	tr.SameSnapshot(before)
	ex.DryRun = false
	rs = apply(t, ex, plan...)
	wantOutcomes(t, rs, "created", "created", "created", "created", "created",
		"refused:permission denied", "refused:owned by neither root nor uid 1000",
		"refused:a link owned by neither root nor uid 1000", "refused:merge_npmrc is not implemented")
	if calls != 4 {
		t.Fatalf("%d runner calls; want 4 (one per consecutive run of user steps, two runs per apply)", calls)
	}
	if tr.Exists("/etc/created-by-user") {
		t.Fatal("the child wrote where only root can: it was not running as the user")
	}
	for _, p := range []string{"/home/u/.config", "/home/u/.config/pip", "/home/u/.config/pip/pip.conf"} {
		st, ok := tr.Stat(p)
		if !ok {
			t.Fatalf("%s missing", p)
		}
		if st.Uid != u || st.Gid != testfs.UserGID {
			t.Fatalf("%s owner %d:%d; want 1000:1000", p, st.Uid, st.Gid)
		}
	}
	if got, _ := tr.Read("/home/u/.config/pip/pip.conf"); got != "user's" {
		t.Fatalf("pip.conf = %q", got)
	}
	if st, _ := tr.Stat("/etc/pip.conf"); st.Uid != 0 {
		t.Fatal("root step not root's")
	}
}

// Run as root, the child entry point refuses everything: it has no allowlist.
func TestServeUserApplyRefusesRoot(t *testing.T) {
	tr := systemTree(t)
	req := `{"root":"` + tr.Root + `","dry_run":false,"steps":[` +
		`{"op":"write_file","dest":"/etc/cron.daily/x","content":"x","owner":{"uid":0,"gid":0},"mode":"0755","reason":"r"}]}`
	var out, errb bytes.Buffer
	before := tr.Snapshot()
	if code := ServeUserApply(strings.NewReader(req), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "running as root; refusing") {
		t.Fatalf("answer %s", out.String())
	}
	tr.SameSnapshot(before)
}

func TestPrintNeverShowsContent(t *testing.T) {
	var b bytes.Buffer
	Print(&b, []Result{
		{Index: 1, Op: WriteFile, Dest: "/home/u/.npmrc", Outcome: "created", Reason: "merged"},
		{Index: 2, Op: WriteFile, Dest: "/etc/evil\nname", Outcome: Refused, Detail: "x", Reason: "r"},
	})
	if strings.Count(b.String(), "\n") != 2 || !strings.Contains(b.String(), `"/etc/evil\nname"`) {
		t.Fatalf("output %q", b.String())
	}
}
