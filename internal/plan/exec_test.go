//go:build linux || darwin || windows

package plan

import (
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const u = testfs.UID

var userOwner = &Owner{UID: u, GID: testfs.UserGID}

func wf(dest, content string, o *Owner, mode string) Step {
	return Step{Op: WriteFile, Dest: dest, Content: str(content), Owner: o, Mode: mode, Reason: "test"}
}

func mkdirStep(dest string, o *Owner, mode string) Step {
	return Step{Op: EnsureDir, Dest: dest, Owner: o, Mode: mode, Reason: "test"}
}

// userPlan is what the uid-1000 child applies in TestUserHalfRunsAsTheUser.
func userPlan() *Plan {
	return &Plan{Schema: Schema, Steps: []Step{
		mkdirStep("/home/u/.config", userOwner, "0755"),
		mkdirStep("/home/u/.config/pip", userOwner, "0700"),
		wf("/home/u/.config/pip/pip.conf", "[global]\n", userOwner, "0600"),
		wf("/home/u/upg/f", "x", userOwner, "0644"),         // decision 4: the user's private group
		wf("/etc/created-by-user", "x", userOwner, "0644"),  // a root directory: only root could
		wf("/home/n/x", "x", userOwner, "0644"),             // another account's directory
		wf("/home/u/.yarnrc.yml/x", "x", userOwner, "0644"), // another account's link
		wf("/home/u/other", "x", &Owner{UID: 1001, GID: 1001}, "0644"),
		{Op: MergeNpmrc, Dest: "/home/u/.npmrc", Content: str("; Managed by ansible-supply-chain-security\nignore-scripts=true\n"), Owner: userOwner, Mode: "0600", Reason: "r"},
	}}
}

// TestHelperUserApply runs as testfs.RunAs's child (uid 1000): it applies
// userPlan under the policy sch apply builds and prints the results.
func TestHelperUserApply(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	pol, _ := trust.PrivateGroup(r, os.Getuid(), os.Getgid())
	ex := &Executor{Resolver: r, Policy: pol, UID: os.Getuid(), GID: os.Getgid(), DryRun: args[1] == "dry"}
	b, _ := json.Marshal(ex.Apply(userPlan()))
	println("RESULTS " + string(b))
}

func childResults(t *testing.T, out string) []report.Result {
	t.Helper()
	i := strings.Index(out, "RESULTS ")
	if i < 0 {
		t.Fatalf("no results from the child:\n%s", out)
	}
	var rs []report.Result
	if err := json.Unmarshal([]byte(strings.SplitN(out[i+8:], "\n", 2)[0]), &rs); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	return rs
}

func wantOutcomes(t *testing.T, rs []report.Result, want ...string) {
	t.Helper()
	if len(rs) != len(want) {
		t.Fatalf("%d results; want %d: %+v", len(rs), len(want), rs)
	}
	for i, r := range rs {
		w := want[i]
		if detail, ok := strings.CutPrefix(w, "refused:"); ok {
			if r.Outcome != report.Refused || !strings.Contains(r.Detail, detail) {
				t.Errorf("step %d %s: %s %q; want refused containing %q", i+1, r.Dest, r.Outcome, r.Detail, detail)
			}
		} else if r.Outcome != w {
			t.Errorf("step %d %s: %s %q; want %s", i+1, r.Dest, r.Outcome, r.Detail, w)
		}
	}
}

// The user half really runs as the user: its files are made by uid 1000 (no
// chown is asked for), it cannot write where only root can, it is refused in
// another account's directory or through its link, and a dry run promises
// only what it could do (I4).
func TestUserHalfRunsAsTheUser(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/etc", "/home")
	tr.File("/etc/passwd", "root:x:0:0::/root:/bin/sh\nu:x:1000:1000::/home/u:/bin/sh\nn:x:65534:65534::/home/n:/bin/sh\n", 0, 0, 0o644)
	tr.File("/etc/group", "root:x:0:\nu:x:1000:\n", 0, 0, 0o644)
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/upg", u, testfs.UserGID, 0o775)
	tr.Dir("/home/n", testfs.Nobody, testfs.Nobody, 0o755)
	tr.Link("/home/u/.yarnrc.yml", "/home/n", testfs.Nobody, testfs.Nobody)

	before := tr.Snapshot()
	out, _ := testfs.RunAs(t, u, testfs.UserGID, "TestHelperUserApply", tr.Root, "dry")
	wantOutcomes(t, childResults(t, out), "would create", "would create", "would create", "would create",
		"refused:cannot be written by this account", "refused:owned by neither root nor uid 1000",
		"refused:a link owned by neither root nor uid 1000", "refused:belongs to uid 1001", "would create")
	tr.SameSnapshot(before)

	out, _ = testfs.RunAs(t, u, testfs.UserGID, "TestHelperUserApply", tr.Root, "real")
	wantOutcomes(t, childResults(t, out), "created", "created", "created", "created",
		"refused:permission denied", "refused:owned by neither root nor uid 1000",
		"refused:a link owned by neither root nor uid 1000", "refused:belongs to uid 1001", "created")
	for _, p := range []string{"/home/u/.config", "/home/u/.config/pip", "/home/u/.config/pip/pip.conf", "/home/u/upg/f", "/home/u/.npmrc"} {
		st, ok := tr.Stat(p)
		if !ok {
			t.Fatalf("%s missing", p)
		}
		if st.Uid != u {
			t.Fatalf("%s owner %d; want 1000", p, st.Uid)
		}
		if p == "/home/u/.npmrc" && st.Mode&0o777 != 0o600 {
			t.Fatalf(".npmrc mode %o; want 0600", st.Mode&0o777)
		}
	}
	if tr.Exists("/etc/created-by-user") {
		t.Fatal("written where only root can: the child was not the user")
	}
}

// Root as the invoker (a container or CI as root): root's own files, written
// by root under the root policy, only inside root's home as the trust
// walk finds it (here /root is ostree's link to /var/roothome).
func TestRootInvokerStaysInItsHome(t *testing.T) {
	testfs.NotOnWindows(t, "sch never works as the system there")
	tr := testfs.New(t)
	tr.Dirs("/etc/profile.d", "/var/roothome")
	tr.Link("/root", "var/roothome", 0, 0)
	r, _ := trust.Open(tr.Root)
	defer r.Close()
	rootOwn := &Owner{UID: 0, GID: 0}
	ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0, Home: "/root"}
	rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{
		mkdirStep("/root/.config", rootOwn, "0755"),
		wf("/root/.config/demo.txt", "x", rootOwn, "0600"),
		wf("/etc/profile.d/evil.sh", "x", rootOwn, "0644"),
		wf("/var/roothome/.npmrc", "x", rootOwn, "0600"), // the same home by its physical name
	}})
	wantOutcomes(t, rs, "created", "created", "refused:outside the home directory", "created")
	if tr.Exists("/etc/profile.d/evil.sh") {
		t.Fatal("root wrote outside its home from the user half")
	}
	if c, _ := tr.Read("/var/roothome/.config/demo.txt"); c != "x" {
		t.Fatal("demo.txt not written")
	}
}

// install_wrapper copies the running sch (Self), never a path from the plan.
func TestUserInstallWrapperCopiesSelf(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home/u/.local/bin")
	r, _ := trust.Open(tr.Root)
	defer r.Close()
	rootOwn := &Owner{UID: 0, GID: 0}
	ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0, Self: func() ([]byte, error) { return []byte("SCH"), nil }}
	rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{{Op: InstallWrapper, Dest: "/home/u/.local/bin/npm", Owner: rootOwn, Mode: "0755", Reason: "r"}}})
	wantOutcomes(t, rs, "created")
	if c, _ := tr.Read("/home/u/.local/bin/npm"); c != "SCH" {
		t.Fatalf("wrapper %q", c)
	}
	ex.Self = nil
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{{Op: InstallWrapper, Dest: "/home/u/.local/bin/pip", Owner: rootOwn, Mode: "0755", Reason: "r"}}})
	wantOutcomes(t, rs, "refused:no sch binary")
}

// N05 (I-f): home confinement refuses sibling prefixes (/home/u2), parent dir
// (/home), symlinks escaping home, and DryRun pending dirs outside home.
func TestHomeConfinementBoundary(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home", "/srv")
	tr.Dir("/home/u", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/home/u2", testfs.UID, testfs.UserGID, 0o755)
	tr.Dir("/srv/out", testfs.UID, testfs.UserGID, 0o755)
	tr.Link("/home/u/esc", "/srv/out", testfs.UID, testfs.UserGID)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	own := &Owner{UID: testfs.UID, GID: testfs.UserGID}
	ex := &Executor{Resolver: r, Policy: trust.User(testfs.UID), UID: testfs.UID, GID: testfs.UserGID, Home: "/home/u"}
	rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{
		wf("/home/u2/evil", "x", own, "0644"),    // sibling prefix: must NOT match /home/u
		wf("/home/evil", "x", own, "0644"),       // parent dir
		wf("/home/u/esc/evil", "x", own, "0644"), // dir symlink escaping home
		wf("/home/u/ok", "x", own, "0644"),       // CONTROL: inside /home/u
	}})
	wantOutcomes(t, rs,
		"refused:outside the home directory",
		"refused:outside the home directory",
		"refused:outside the home directory",
		"created",
	)
	if tr.Exists("/home/u2/evil") || tr.Exists("/home/evil") || tr.Exists("/srv/out/evil") {
		t.Fatal("home confinement escaped")
	}
	// DryRun must not record an outside-home directory as pending, so the
	// follow-up file step is refused too.
	ex.DryRun = true
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{
		mkdirStep("/home/u2/pending", own, "0755"),
		wf("/home/u2/pending/f", "x", own, "0644"),
	}})
	wantOutcomes(t, rs, "refused:outside the home directory", "refused:does not exist")
}

// TestMergeNpmrc exercises MergeNpmrc end to end: creates 0600 when missing,
// preserves tokens while removing conflicting keys after a 0600 copy beside
// the file, never leaks secrets in Result fields, tightens 0644 to 0600,
// stays idempotent, writes nothing on dry run, and refuses NUL / symlinks.
func TestMergeNpmrc(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	own := &Owner{UID: 0, GID: 0}
	settings := "; Managed by ansible-supply-chain-security\nignore-scripts=true\nfund=false\n"
	step := Step{Op: MergeNpmrc, Dest: "/home/u/.npmrc", Content: str(settings), Owner: own, Mode: "0600", Reason: "npmrc"}

	// Seed an existing 0644 file with a secret authToken and a conflicting key.
	secret := "npm_SUPERSECRET_TOKEN_987654321"
	orig := "//registry.npmjs.org/:_authToken=" + secret + "\nignore-scripts=false\n"
	tr.File("/home/u/.npmrc", orig, 0, 0, 0o644)

	ex := &Executor{Resolver: r, Policy: trust.User(u), UID: 0, GID: 0, DryRun: true}
	before := tr.Snapshot()
	rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
	wantOutcomes(t, rs, "would replace")
	if !strings.Contains(rs[0].Detail, "removed ignore-scripts") || !strings.Contains(rs[0].Detail, "0600 copy") {
		t.Fatalf("dry detail %q", rs[0].Detail)
	}
	if strings.Contains(rs[0].Detail, secret) {
		t.Fatalf("secret leaked in dry detail: %q", rs[0].Detail)
	}
	tr.SameSnapshot(before)

	// Real merge: 0600 copy made first, token kept, conflicting line removed, mode tightened to 0600.
	ex.DryRun = false
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
	wantOutcomes(t, rs, "replaced")
	if strings.Contains(rs[0].Detail, secret) {
		t.Fatalf("secret leaked in detail: %q", rs[0].Detail)
	}
	got, ok := tr.Read("/home/u/.npmrc")
	if !ok || !strings.Contains(got, secret) || !strings.Contains(got, "ignore-scripts=true\n") || strings.Contains(got, "ignore-scripts=false") {
		t.Fatalf("merged content wrong:\n%s", got)
	}
	st, _ := tr.Stat("/home/u/.npmrc")
	if st.Mode&0o777 != 0o600 {
		t.Fatalf(".npmrc mode %o; want 0600", st.Mode&0o777)
	}
	// Verify exactly one 0600 backup copy exists with the original content.
	var cp string
	for _, n := range tr.Entries("/home/u") {
		if strings.HasPrefix(n, ".npmrc.") && strings.HasSuffix(n, "~") {
			cp = n
		}
	}
	if cp == "" {
		t.Fatalf("no 0600 copy made: %v", tr.Entries("/home/u"))
	}
	if c, _ := tr.Read("/home/u/" + cp); c != orig {
		t.Fatalf("copy content = %q; want %q", c, orig)
	}
	if cst, _ := tr.Stat("/home/u/" + cp); cst.Mode&0o777 != 0o600 {
		t.Fatalf("copy mode %o; want 0600", cst.Mode&0o777)
	}

	// Second run is idempotent and creates no extra copy.
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
	wantOutcomes(t, rs, "unchanged")

	// NUL bytes refused without touching file.
	tr.File("/home/u/.npmrc", "a\x00b\n", 0, 0, 0o600)
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
	wantOutcomes(t, rs, "refused:NUL")

	// Symlink refused.
	os.Remove(tr.Path("/home/u/.npmrc"))
	tr.Link("/home/u/.npmrc", "/etc/shadow", 0, 0)
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
	wantOutcomes(t, rs, "refused:symbolic link")
}

// A self-check verifies content. It does not tell this installation record
// what was at the path before the first change it recorded.
func TestPreserveUntrackedConfig(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home", "/home/u")
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ex := &Executor{Resolver: r, Policy: trust.User(testfs.Runner), UID: testfs.Runner, GID: 0}
	content := func(days string) string {
		b, err := selfcheck.Written(selfcheck.Pip, []byte("# Managed by ansible-supply-chain-security\n[global]\nmin-release-age = "+days+"\n"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	old, next := content("2"), content("3")
	t.Run("special mode", func(t *testing.T) {
		testfs.NotOnWindows(t, "a file has no such bits there")
		dest := "/home/u/special"
		tr.File(dest, "", testfs.Runner, 0, 0o1600)
		before := tr.Snapshot()
		step := wf(dest, next, &Owner{UID: testfs.Runner, GID: 0}, "0600")
		step.SelfCheck = "pip"
		for _, dry := range []bool{true, false} {
			ex.DryRun = dry
			wantOutcomes(t, ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}}), "refused:special permission bits")
			tr.SameSnapshot(before)
		}
	})
	for _, tc := range []struct {
		name, original string
	}{{"managed", old}, {"empty", ""}, {"whitespace", " \n"}} {
		t.Run(tc.name, func(t *testing.T) {
			dest := "/home/u/" + tc.name
			tr.File(dest, tc.original, testfs.Runner, 0, 0o600)
			// Another scope may already depend on an identical copy.
			// A successful removal consumes the copy in its own record.
			sibling := tc.name + ".100.2026-12-17@01:02:03~"
			if runtime.GOOS == "windows" {
				sibling = strings.ReplaceAll(sibling, ":", "-") // as safefs names it there
			}
			tr.File("/home/u/"+sibling, tc.original, testfs.Runner, 0, 0o600)
			step := wf(dest, next, &Owner{UID: testfs.Runner, GID: 0}, "0600")
			step.SelfCheck = "pip"
			p := &Plan{Schema: Schema, Steps: []Step{step}}
			ex.DryRun = true
			before := tr.Snapshot()
			preview := ex.Apply(p)
			tr.SameSnapshot(before)
			ex.DryRun = false
			wantOutcomes(t, ex.Apply(p), "replaced")
			sr := ex.Records[dest]
			if sr.Prior != "backup" || sr.Backup == "" || sr.BackupSHA256 != sr.ExistingSHA256 || sr.ExistingSHA256 == "" {
				t.Fatalf("missing prior file metadata: %+v", sr)
			}
			if sr.Backup == sibling {
				t.Fatal("adopted a backup that another record may still need")
			}
			if !strings.Contains(preview[0].Detail, "0600 copy") {
				t.Fatalf("preview omitted the backup: %+v", preview)
			}
			if got, ok := tr.Read("/home/u/" + sr.Backup); !ok || got != tc.original {
				t.Fatal("backup differs from original")
			}
			if st, ok := tr.Stat("/home/u/" + sr.Backup); !ok || st.Mode&0o777 != 0o600 {
				t.Fatal("backup is missing or has the wrong mode")
			}
		})
	}
}

// TestSelfCheckAndCreateOnly covers selfcheck-guarded per-user files (ours,
// stock NuGet, foreign refused vs AcceptForeign 0600 copy, NUL = foreign) and
// Poetry's create-only rule.
func TestSelfCheckAndCreateOnly(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home", "/home/u")
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	own := &Owner{UID: 0, GID: 0}
	ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0}

	// 1. SelfCheck: foreign refused by default, replaced after 0600 copy with AcceptForeign.
	secret := "MY-PRIVATE-KEY-123"
	tr.File("/home/u/.yarnrc.yml", "npmAuthToken: "+secret+"\n", 0, 0, 0o644)
	newYarn := "# Managed by ansible-supply-chain-security; self-check sha256:0000\nenableScripts: false\n"
	yarnStep := Step{Op: WriteFile, Dest: "/home/u/.yarnrc.yml", Content: str(newYarn), Owner: own, Mode: "0644", SelfCheck: "yarn", Reason: "yarn"}
	before := tr.Snapshot()
	wantOutcomes(t, ex.Apply(&Plan{Schema: Schema, Steps: []Step{yarnStep}}), "refused:not ours (foreign)")
	tr.SameSnapshot(before)

	ex.AcceptForeign = true
	rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{yarnStep}})
	wantOutcomes(t, rs, "replaced")
	if strings.Contains(rs[0].Detail, secret) {
		t.Fatalf("secret leaked: %q", rs[0].Detail)
	}
	var cp string
	for _, n := range tr.Entries("/home/u") {
		if strings.HasPrefix(n, ".yarnrc.yml.") && strings.HasSuffix(n, "~") {
			cp = n
		}
	}
	if cp == "" {
		t.Fatalf("no 0600 copy made: %v", tr.Entries("/home/u"))
	}
	if cst, _ := tr.Stat("/home/u/" + cp); cst.Mode&0o777 != 0o600 {
		t.Fatalf("copy mode %o; want 0600", cst.Mode&0o777)
	}

	// 2. Stock dotnet NuGet.Config replaced with 0600 copy even when AcceptForeign is false.
	ex.AcceptForeign = false
	stockNuget := "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" protocolVersion=\"3\" />\n  </packageSources>\n</configuration>"
	tr.File("/home/u/NuGet.Config", stockNuget, 0, 0, 0o644)
	nugetStep := Step{Op: WriteFile, Dest: "/home/u/NuGet.Config", Content: str("<configuration/>\n"), Owner: own, Mode: "0644", SelfCheck: "nuget", Reason: "nuget"}
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{nugetStep}})
	wantOutcomes(t, rs, "replaced")
	if !strings.Contains(rs[0].Detail, "stock config copied") {
		t.Fatalf("nuget detail %q", rs[0].Detail)
	}

	// 3. CreateOnly (Poetry): creates when missing, keeps existing user file untouched.
	poetryStep := Step{Op: WriteFile, Dest: "/home/u/config.toml", Content: str("[solver]\nmin-release-age = 2\n"), Owner: own, Mode: "0644", CreateOnly: true, Reason: "poetry"}
	wantOutcomes(t, ex.Apply(&Plan{Schema: Schema, Steps: []Step{poetryStep}}), "created")
	tr.File("/home/u/config.toml", "[virtualenvs]\nin-project = true\n", 0, 0, 0o644)
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{poetryStep}})
	wantOutcomes(t, rs, "unchanged")
	if got, _ := tr.Read("/home/u/config.toml"); got != "[virtualenvs]\nin-project = true\n" {
		t.Fatalf("create_only overwrote existing file: %q", got)
	}

	// 4. ManagedMarker (cargo cooldown.toml / gradle init script):
	//    - creates when missing;
	//    - replaces cleanly when existing carries our marker on line 1 or 2;
	//    - refuses foreign file without marker (or with NUL) unless AcceptForeign (0600 copy).
	marker := "# Managed by ansible-supply-chain-security. Local edits are overwritten."
	v1 := "# Cargo publish-age gate\n" + marker + "\nglobal-min-publish-age = \"48h\"\n"
	v2 := "# Cargo publish-age gate\n" + marker + "\nglobal-min-publish-age = \"72h\"\n"
	mStep1 := Step{Op: WriteFile, Dest: "/home/u/cooldown.toml", Content: str(v1), Owner: own, Mode: "0644", ManagedMarker: marker, Reason: "cargo cooldown"}
	mStep2 := Step{Op: WriteFile, Dest: "/home/u/cooldown.toml", Content: str(v2), Owner: own, Mode: "0644", ManagedMarker: marker, Reason: "cargo cooldown"}
	wantOutcomes(t, ex.Apply(&Plan{Schema: Schema, Steps: []Step{mStep1}}), "created")
	wantOutcomes(t, ex.Apply(&Plan{Schema: Schema, Steps: []Step{mStep1}}), "unchanged")
	rsManaged := ex.Apply(&Plan{Schema: Schema, Steps: []Step{mStep2}})
	wantOutcomes(t, rsManaged, "replaced")
	if !strings.Contains(rsManaged[0].Detail, "(0600)") {
		t.Fatalf("managed replace should back up modified content (0600): %q", rsManaged[0].Detail)
	}
	if got, _ := tr.Read("/home/u/cooldown.toml"); got != v2 {
		t.Fatalf("managed replace failed: %q", got)
	}
	// Check that restoring v1 and re-applying mStep2 reuses the identical 0600 backup.
	tr.File("/home/u/cooldown.toml", v1, 0, 0, 0o644)
	rsReuse := ex.Apply(&Plan{Schema: Schema, Steps: []Step{mStep2}})
	wantOutcomes(t, rsReuse, "replaced")
	if !strings.Contains(rsReuse[0].Detail, "identical 0600 copy already exists") {
		t.Fatalf("expected deduplicated backup note: %q", rsReuse[0].Detail)
	}
	tr.File("/home/u/cooldown.toml", "[cooldown]\ncustom = true\n", 0, 0, 0o644)
	wantOutcomes(t, ex.Apply(&Plan{Schema: Schema, Steps: []Step{mStep2}}), "refused:does not carry our managed header")
	tr.File("/home/u/cooldown.toml", marker+"\n\x00evil\n", 0, 0, 0o644)
	wantOutcomes(t, ex.Apply(&Plan{Schema: Schema, Steps: []Step{mStep2}}), "refused:does not carry our managed header")
	tr.File("/home/u/cooldown.toml", "token = \"SECRET-COOLDOWN\"\n", 0, 0, 0o644)
	ex.AcceptForeign = true
	rs = ex.Apply(&Plan{Schema: Schema, Steps: []Step{mStep2}})
	wantOutcomes(t, rs, "replaced")
	if strings.Contains(rs[0].Detail, "SECRET-COOLDOWN") || !strings.Contains(rs[0].Detail, "(0600)") {
		t.Fatalf("managed AcceptForeign detail: %q", rs[0].Detail)
	}
	// P1R1-7 (npm-before-false-plan, npm-wild-false-plan): user-half MergeNpmrc
	// removes before=null (0600 copy) and warns on wildcard exclude.
	tr.File("/home/u/.npmrc-opts", "before=null\nmin-release-age-exclude[]=*\nregistry=https://r.example/\n", 0, 0, 0o600)
	npmSettings := "; Managed by ansible-supply-chain-security\nignore-scripts=true\nmin-release-age=2\n"
	rsNpm := ex.Apply(&Plan{Schema: Schema, Steps: []Step{{
		Op: MergeNpmrc, Dest: "/home/u/.npmrc-opts", Content: str(npmSettings), Owner: own, Mode: "0600", Reason: "npmrc",
	}}})
	wantOutcomes(t, rsNpm, "replaced")
	if !strings.Contains(rsNpm[0].Detail, "removed before") || !strings.Contains(rsNpm[0].Detail, "wildcard glob") || !strings.Contains(rsNpm[0].Detail, "(0600)") {
		t.Fatalf("user MergeNpmrc detail missing expected notes: %q", rsNpm[0].Detail)
	}
	if got, _ := tr.Read("/home/u/.npmrc-opts"); strings.Contains(got, "before=null") || !strings.Contains(got, "registry=https://r.example/\n") {
		t.Fatalf("user MergeNpmrc content wrong:\n%s", got)
	}
}

func TestComposerReapplyKeepsAudit(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home/u")
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0}
	for _, kind := range []string{"composer", "composer-home"} {
		path := "/home/u/" + kind
		old := "{\n  \"config\": {\n    \"allow-plugins\": {},\n    \"audit\": {\n      \"abandoned\": \"fail\",\n      \"block-insecure\": true,\n      \"block-abandoned\": true    },\n    \"policy\": {\n      \"cooldown\": {\n        \"period\": 172800,\n        \"block\": true\n      }\n    }\n  }\n}\n"
		if selfcheck.Classify(selfcheck.Kind(kind), []byte(old)) != selfcheck.Ours {
			t.Fatal("invalid control")
		}
		tr.File(path, old, 0, 0, 0644)
		step := wf(path, old[:strings.Index(old, "\"audit\"")]+old[strings.Index(old, "\"policy\""):], &Owner{UID: 0, GID: 0}, "0644")
		step.SelfCheck = kind
		for _, dry := range []bool{true, false} {
			ex.DryRun = dry
			rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
			current, _ := tr.Read(path)
			if current != old || len(rs) != 1 || rs[0].Outcome != report.Kept || !strings.Contains(rs[0].Detail, "audit settings") {
				t.Errorf("%s, dry=%v: %+v", kind, dry, rs)
			}
		}
	}
}

// A Composer file that also blocks abandoned packages, as v2 and earlier
// builds wrote it, is replaced by the one Render makes now: dropping that one
// setting is no loss of the audit settings (TestComposerReapplyKeepsAudit is
// the control). A person's own file with the same setting is still refused.
func TestComposerOldAbandonedBlockReplaced(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home/u")
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	raw, err := os.ReadFile("../render/testdata/v2/blobs/user-composer-332ffb62ca35a000") // v2's, for 2.9.0
	if err != nil {
		t.Fatal(err)
	}
	old := string(raw)
	version := policy.MustVersion("2.9.0")
	fs, err := render.Render(render.Defaults(), render.Facts{Now: time.Unix(1700000000, 0), Composer: &version})
	if err != nil {
		t.Fatal(err)
	}
	now := ""
	for _, f := range fs {
		if f.Name == render.UserPrefix+"composer" {
			now = string(f.Data)
		}
	}
	if !strings.Contains(old, `"block-abandoned": true`) || strings.Contains(now, "block-abandoned") || !strings.Contains(now, `"block-insecure": true`) {
		t.Fatalf("invalid control:\n%s\n%s", old, now)
	}
	const path = "/home/u/config.json"
	step := wf(path, now, &Owner{UID: testfs.Runner, GID: 0}, "0644")
	step.SelfCheck = "composer"
	ex := &Executor{Resolver: r, Policy: trust.User(testfs.Runner), UID: testfs.Runner, GID: 0}
	apply := func() report.Result {
		t.Helper()
		rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
		if len(rs) != 1 {
			t.Fatalf("%+v", rs)
		}
		return rs[0]
	}
	tr.File(path, old, testfs.Runner, 0, 0o644)
	if res := apply(); res.Outcome != "replaced" {
		t.Errorf("over the old file: %+v", res)
	}
	if got, _ := tr.Read(path); got != now {
		t.Errorf("wrote\n%s", got)
	}
	if res := apply(); res.Outcome != "unchanged" {
		t.Errorf("a second time: %+v", res)
	}
	own := strings.Replace(old, "{\n", "{\n  \"description\": \"mine\",\n", 1)
	tr.File(path, own, testfs.Runner, 0, 0o644)
	if res := apply(); res.Outcome != report.Refused {
		t.Errorf("a person's own file: %+v", res)
	}
	if got, _ := tr.Read(path); got != own {
		t.Error("changed a person's own file")
	}
}
