//go:build linux

package root

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"golang.org/x/sys/unix"
)

// ZSH1-3 (PL2-5 in root's half): a write refused after root copied the file
// it was to replace names the 0600 copy it leaves, as the person's half does
// (plan.step). Each of root's three copying writes: writeFile (an /etc file
// passed to --accept-overwrite), mergeNpmrc (a line that sets one of sch's
// keys is taken out) and mergeEnv (a file that was there before sch, for a
// new window), on /etc/environment and, with the macOS plan, /etc/zshenv. The
// write fails because the file is a mount point (a bind mount: rename gives
// EBUSY), as in the review's measurement. The token-shaped value is never in
// the refusal (rule 1.9). CONTROL: on d3dd6ec each refusal named no copy, and
// the copy was there all the same.
func TestZSH1_3RootRefusedWriteNamesItsCopy(t *testing.T) {
	testfs.RequireRoot(t)
	if !rootCanBindMount() {
		// The fake trees hold files of other accounts, which a user
		// namespace of one id cannot make, so this needs root's own mount
		// privilege. PL2-6: under SCH_REQUIRE_ROOT_TESTS (CI's root run)
		// its absence fails, as TestPOL1_4's does.
		if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
			t.Fatal("root may not bind-mount here (no CAP_SYS_ADMIN), and SCH_REQUIRE_ROOT_TESTS is set")
		}
		t.Skip("root may not bind-mount here (no CAP_SYS_ADMIN)")
	}
	const secret = "tok-ZSH13-never-printed"
	o48 := Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true}
	o72 := Options{ReleaseAgeHours: 72, Configs: true, EnvLayer: true}
	for _, tc := range []struct {
		name, dest string
		zsh        bool
		// setup leaves dest as root is to find it, and returns the options
		// of the apply whose write is to fail.
		setup func(*testing.T, *testfs.Tree, *Executor) Options
	}{
		{"writeFile", "/etc/uv/uv.toml", false, func(t *testing.T, tr *testfs.Tree, _ *Executor) Options {
			tr.Dirs("/etc/uv")
			tr.File("/etc/uv/uv.toml", "[global]\nindex-url = https://u:"+secret+"@idx.example.invalid/simple\n", 0, 0, 0o644)
			o := o48
			o.AcceptOverwrite = []string{"/etc/uv/uv.toml"}
			return o
		}},
		{"mergeNpmrc", "/etc/npmrc", false, func(t *testing.T, tr *testfs.Tree, _ *Executor) Options {
			tr.File("/etc/npmrc", "ignore-scripts=false\n//registry.example.invalid/:_authToken="+secret+"\n", 0, 0, 0o644)
			return o48
		}},
		{"mergeEnv /etc/environment", "/etc/environment", false, preexistingEnv(o48, o72, "/etc/environment", "SCH_TOKEN="+secret+"\n")},
		{"mergeEnv /etc/zshenv", ZshenvPath, true, preexistingEnv(o48, o72, ZshenvPath, "export SCH_TOKEN="+secret+"\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tr *testfs.Tree
			var ex *Executor
			if tc.zsh {
				tr, ex = zshenvHost(t)
			} else {
				tr, ex = hostTree(t)
			}
			o := tc.setup(t, tr, ex)
			before, _ := tr.Read(tc.dest)
			p := tr.Path(tc.dest)
			if err := unix.Mount(p, p, "", unix.MS_BIND, ""); err != nil {
				t.Fatalf("bind mount: %v", err)
			}
			defer unix.Unmount(p, unix.MNT_DETACH)
			rs := ex.Apply(context.Background(), o, Facts{Now: fixedTestNow})
			var r report.Result
			for _, x := range rs {
				if x.Dest == tc.dest {
					r = x
				}
			}
			if r.Outcome != report.Refused || !strings.Contains(r.Detail, "mount point") {
				t.Fatalf("%s: %s %q (all: %q)", tc.dest, r.Outcome, r.Detail, outcomes(rs))
			}
			if strings.Contains(r.Detail, secret) {
				t.Fatal("the refusal holds the file's token")
			}
			var copies []string
			dir := filepath.Dir(tc.dest)
			for _, n := range tr.Entries(dir) {
				if strings.HasPrefix(n, filepath.Base(tc.dest)+".") && strings.HasSuffix(n, "~") {
					copies = append(copies, dir+"/"+n)
				}
			}
			if len(copies) != 1 {
				t.Fatalf("copies beside %s: %q", tc.dest, copies)
			}
			m := regexp.MustCompile(`the file as it was is in the 0600 copy ([^\s,]+), which (no record|root's record) names`).FindStringSubmatch(r.Detail)
			if m == nil || m[1] != copies[0] {
				t.Fatalf("the refusal does not name the copy %s: %q", copies[0], r.Detail)
			}
			got, _ := tr.Read(copies[0])
			st, _ := tr.Stat(copies[0])
			if got != before || st.Mode&0o7777 != 0o600 || st.Uid != 0 {
				t.Fatalf("the copy: %d bytes (the file had %d), mode %o, uid %d", len(got), len(before), st.Mode&0o7777, st.Uid)
			}
			if after, _ := tr.Read(tc.dest); after != before {
				t.Fatal("the mounted file changed")
			}
		})
	}
}

// preexistingEnv leaves dest holding, before sch, exactly what an apply of
// first writes over host: a later apply of next (another window) copies it
// before it writes (mergeEnv's preexisting case).
func preexistingEnv(first, next Options, dest, host string) func(*testing.T, *testfs.Tree, *Executor) Options {
	return func(t *testing.T, tr *testfs.Tree, ex *Executor) Options {
		t.Helper()
		tr.File(dest, host, 0, 0, 0o644)
		if report.AnyRefused(ex.Apply(context.Background(), first, Facts{Now: fixedTestNow})) {
			t.Fatal("the first apply was refused")
		}
		// As if the file were there before sch: no record (root's 0644 one
		// and its private one), then an apply that finds it unchanged.
		for _, n := range []string{RecordName, PrivateName} {
			if err := os.Remove(tr.Path(RecordDir + "/" + n)); err != nil {
				t.Fatal(err)
			}
		}
		rs := ex.Apply(context.Background(), first, Facts{Now: fixedTestNow})
		if report.AnyRefused(rs) {
			t.Fatalf("the second apply was refused: %q", outcomes(rs))
		}
		if e, ok := readRecord(t, tr).Files[dest]; !ok || e.Prior != PriorPreexisting {
			t.Fatalf("CONTROL: %s is not recorded as there before sch: %+v", dest, e)
		}
		return next
	}
}

// rootCanBindMount reports whether this process may bind-mount (real root,
// or CAP_SYS_ADMIN).
func rootCanBindMount() bool {
	d, err := os.MkdirTemp("", "sch-mnt-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(d)
	f := filepath.Join(d, "f")
	if os.WriteFile(f, nil, 0o600) != nil {
		return false
	}
	if unix.Mount(f, f, "", unix.MS_BIND, "") != nil {
		return false
	}
	unix.Unmount(f, unix.MNT_DETACH)
	return true
}

func TestSystemPipMountedRetry(t *testing.T) {
	testfs.RequireRoot(t)
	if !rootCanBindMount() {
		if os.Getenv("SCH_REQUIRE_ROOT_TESTS") != "" {
			t.Fatal("root mount tests unavailable")
		}
		t.Skip("no mount namespace")
	}
	tr, ex := hostTree(t)
	const path = "/etc/pip.conf"
	tr.File(path, p2d2Orig, 0, 0, 0600)
	original := tr.Path(path)
	if err := unix.Mount(original, original, "", unix.MS_BIND, ""); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(original, unix.MNT_DETACH)
	// Bind mounts and statx mount IDs are separate capabilities.
	var st unix.Statx_t
	if unix.Statx(unix.AT_FDCWD, original, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &st) != nil || st.Mask&unix.STATX_MNT_ID == 0 {
		rs := ex.Apply(context.Background(), p2d2Opts(48), Facts{Now: fixedTestNow})
		r := xf1Result(rs, path)
		if r.Outcome != report.Refused || !strings.Contains(r.Detail, "mount point") || !strings.Contains(r.Detail, "0600 copy") {
			t.Fatalf("guarded rename did not report its backup: %v", r)
		}
		if value, _ := tr.Read(path); value != p2d2Orig {
			t.Fatal("changed a mounted file")
		}
		return
	}
	before := tr.Snapshot()
	for _, dry := range []bool{true, false, false} {
		ex.DryRun = dry
		rs := ex.Apply(context.Background(), p2d2Opts(48), Facts{Now: fixedTestNow})
		r := xf1Result(rs, path)
		if r.Outcome != report.Refused || !strings.Contains(r.Detail, "mount point") {
			t.Fatalf("expected a refusal before copying: %v", r)
		}
		tr.SameSnapshot(before)
	}
}
