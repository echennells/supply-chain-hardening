//go:build linux

package main

// Controls for review 2d-product-1 (P2D1-1, P2D1-2, P2D1-3, P2D1-7), through
// the command. Each fails on b187976 and passes after the fix, so this file
// uses only what b187976 already had.
//
// Remove's policy: it restores or deletes a file only when the file is
// exactly what sch last wrote and any copy it would put back verifies.
// Anything else is refused, and the refusal names the one way out: make the
// file what you want by hand, then sch remove --forget=<path>, which drops
// the path from sch's record and touches no file. These tests prove that way
// out for each kind of refusal, root's and the caller's own.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

const (
	p2d2Orig    = "[global]\ntimeout = 10\n"
	p2d2RecDir  = root.RecordDir
	p2d2RecPath = root.RecordDir + "/" + root.RecordName
	p2d2Priv    = root.RecordDir + "/" + root.PrivateName
)

func p2d2Opts(h int) string {
	return fmt.Sprintf(`{"release_age_hours":%d,"configs":true,"accept_overwrite":["/etc/pip.conf"]}`, h)
}

func p2d2RootApply(t *testing.T, tr *testfs.Tree, opts string) {
	t.Helper()
	if r := rootApplyOn(t, tr, opts); r.code != "0" {
		t.Fatalf("setup: root-apply %s: %+v", opts, r)
	}
}

func p2d2RootRemove(t *testing.T, args ...string) (int, string) {
	t.Helper()
	code, out, errs := runSch("", append([]string{"sch", "root-remove"}, args...)...)
	return code, out + errs
}

// p2d2Line is the report line for dest (the last one).
func p2d2Line(out, dest string) string {
	var line string
	for _, l := range strings.Split(out, "\n") {
		fs := strings.Fields(l)
		if len(fs) > 0 && fs[0] == "would" {
			fs = fs[1:]
		}
		if len(fs) >= 3 && strings.TrimSuffix(fs[2], ":") == dest {
			line = l
		}
	}
	return line
}

// p2d2RefusedFiles is every file a remove refused.
func p2d2RefusedFiles(out string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if fs := strings.Fields(l); len(fs) >= 3 && fs[0] == "refused" && fs[1] == "remove_file" {
			got = append(got, strings.TrimSuffix(fs[2], ":"))
		}
	}
	return got
}

// p2d2Copies is every 0600 copy beside dest, by path.
func p2d2Copies(tr *testfs.Tree, dest string) []string {
	dir, base := filepath.Dir(dest), filepath.Base(dest)
	var out []string
	for _, n := range tr.Entries(dir) {
		if safefs.IsBackupName(base, n) {
			out = append(out, dir+"/"+n)
		}
	}
	return out
}

// p2d2Without is a snapshot without the record directories, whose files the
// forget changes.
func p2d2Without(snap map[string]string, dirs ...string) map[string]string {
	out := map[string]string{}
	for k, v := range snap {
		skip := false
		for _, d := range dirs {
			if k == d || strings.HasPrefix(k, d+"/") {
				skip = true
			}
		}
		if !skip {
			out[k] = v
		}
	}
	return out
}

// p2d2Same fails unless every file and link is as before and nothing
// appeared. A directory may go (remove takes away an empty one sch made, and
// only an empty one can go) and its link count may drop with it.
func p2d2Same(t *testing.T, before, after map[string]string) {
	t.Helper()
	dirNoLinks := func(v string) string {
		if i := strings.Index(v, " n "); i >= 0 {
			if j := strings.IndexByte(v[i+3:], ' '); j >= 0 {
				return v[:i] + v[i+3+j:]
			}
			return v[:i]
		}
		return v
	}
	for k, v := range before {
		if strings.HasPrefix(v, "d") {
			if a, ok := after[k]; ok && dirNoLinks(a) != dirNoLinks(v) {
				t.Errorf("changed: %s\n  before: %s\n  after:  %s", k, v, a)
			}
			continue
		}
		if after[k] != v {
			t.Errorf("changed: %s\n  before: %s\n  after:  %s", k, v, after[k])
		}
	}
	for k, v := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("appeared: %s (%s)", k, v)
		}
	}
}

// p2d2Refused checks the refusal of dest: it says what is there, where each
// copy is, and the way out.
func p2d2Refused(t *testing.T, tr *testfs.Tree, out, dest string) {
	t.Helper()
	copies := p2d2Copies(tr, dest)
	line := p2d2Line(out, dest)
	if !strings.HasPrefix(line, "refused") {
		t.Fatalf("remove did not refuse %s: %q\n%s", dest, line, out)
	}
	if !strings.Contains(line, "sch remove --forget="+dest) {
		t.Errorf("the refusal of %s names no way out: %q", dest, line)
	}
	for _, c := range copies {
		if !strings.Contains(line, c) {
			t.Errorf("the refusal of %s does not say where copy %s is: %q", dest, c, line)
		}
	}
}

// TestP2D2_RootWayOut: every kind of refusal of root's files ends with
// sch remove --forget, which changes no file.
func TestP2D2_RootWayOut(t *testing.T) {
	const pip, rc = "/etc/pip.conf", "/etc/npmrc"
	editPip := "[global]\nindex-url = https://pypi.corp.invalid/simple\n"
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, tr *testfs.Tree) []string // the paths refused
		// fix is what the person does by hand after reading the refusal.
		fix func(t *testing.T, tr *testfs.Tree)
	}{
		{name: "P2D1-1 the private record write failed (both record files from apply 1)",
			setup: func(t *testing.T, tr *testfs.Tree) []string {
				tr.File(pip, p2d2Orig, 0, 0, 0o640)
				p2d2RootApply(t, tr, p2d2Opts(48))
				pub, _ := tr.Read(p2d2RecPath)
				priv, _ := tr.Read(p2d2Priv)
				p2d2RootApply(t, tr, p2d2Opts(72))
				tr.File(p2d2RecPath, pub, 0, 0, 0o644)
				tr.File(p2d2Priv, priv, 0, 0, 0o600)
				return []string{pip, rc}
			}},
		{name: "P2D1-1 the private record is lost",
			setup: func(t *testing.T, tr *testfs.Tree) []string {
				tr.File(pip, p2d2Orig, 0, 0, 0o640)
				p2d2RootApply(t, tr, p2d2Opts(48))
				os.Remove(tr.Path(p2d2Priv))
				return []string{pip}
			},
			fix: func(t *testing.T, tr *testfs.Tree) { tr.File(pip, p2d2Orig, 0, 0, 0o640) }},
		{name: "XR1-4 edited after apply, then applied again",
			setup: func(t *testing.T, tr *testfs.Tree) []string {
				tr.File(pip, p2d2Orig, 0, 0, 0o640)
				p2d2RootApply(t, tr, p2d2Opts(48))
				tr.File(pip, editPip, 0, 0, 0o640)
				p2d2RootApply(t, tr, p2d2Opts(48))
				return []string{pip}
			},
			fix: func(t *testing.T, tr *testfs.Tree) { tr.File(pip, editPip, 0, 0, 0o640) }},
		{name: "P2D1-7 edited after apply, then a window change",
			setup: func(t *testing.T, tr *testfs.Tree) []string {
				tr.File(pip, p2d2Orig, 0, 0, 0o640)
				p2d2RootApply(t, tr, p2d2Opts(48))
				tr.File(pip, editPip, 0, 0, 0o640)
				p2d2RootApply(t, tr, p2d2Opts(72))
				return []string{pip}
			},
			fix: func(t *testing.T, tr *testfs.Tree) { tr.File(pip, p2d2Orig, 0, 0, 0o640) }},
		{name: "P2D1-2 an edit inside sch's npmrc block",
			setup: func(t *testing.T, tr *testfs.Tree) []string {
				p2d2RootApply(t, tr, p2d2Opts(48))
				cur, _ := tr.Read(rc)
				if !strings.Contains(cur, "\nignore-scripts=true\n") {
					t.Fatalf("setup: %q", cur)
				}
				tr.File(rc, strings.Replace(cur, "\nignore-scripts=true\n", "\nignore-scripts=false\n", 1)+"//registry.corp.invalid/:_authToken=NEW_TOK\n", 0, 0, 0o644)
				p2d2RootApply(t, tr, p2d2Opts(72))
				return []string{rc}
			}},
		{name: "P2D1-3b the npmrc block's first line deleted",
			setup: func(t *testing.T, tr *testfs.Tree) []string {
				p2d2RootApply(t, tr, p2d2Opts(48))
				cur, _ := tr.Read(rc)
				_, rest, _ := strings.Cut(cur, "\n")
				tr.File(rc, rest+"ignore-scripts=false\n//registry.corp.invalid/:_authToken=NEW_TOK\n", 0, 0, 0o644)
				p2d2RootApply(t, tr, p2d2Opts(72))
				return []string{rc}
			}},
		{name: "a file sch made, changed since",
			setup: func(t *testing.T, tr *testfs.Tree) []string {
				p2d2RootApply(t, tr, p2d2Opts(48))
				tr.File(pip, p2d2Orig+"# mine\n", 0, 0, 0o644)
				return []string{pip}
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := fakeHost(t)
			want := c.setup(t, tr)
			code, out := p2d2RootRemove(t)
			if code == 0 {
				t.Fatalf("remove did not refuse:\n%s", out)
			}
			refused := p2d2RefusedFiles(out)
			for _, dest := range want {
				if !slices.Contains(refused, dest) {
					t.Errorf("remove did not refuse %s:\n%s", dest, out)
				}
			}
			for _, dest := range refused {
				p2d2Refused(t, tr, out, dest)
			}
			if c.fix != nil {
				c.fix(t, tr)
			}
			args := []string{}
			for _, dest := range refused {
				args = append(args, "--forget="+dest)
			}
			before := p2d2Without(tr.Snapshot(), p2d2RecDir)
			code, out = p2d2RootRemove(t, args...)
			if code != 0 {
				t.Fatalf("remove %v: code %d\n%s", args, code, out)
			}
			for _, dest := range refused {
				if line := p2d2Line(out, dest); !strings.HasPrefix(line, "forgotten") {
					t.Errorf("remove --forget=%s: %q", dest, line)
				}
			}
			p2d2Same(t, before, p2d2Without(tr.Snapshot(), p2d2RecDir))
			if tr.Exists(p2d2RecPath) || tr.Exists(p2d2Priv) {
				t.Errorf("root's record is left after every entry was removed or forgotten:\n%s", out)
			}
		})
	}
}

// TestP2D2_UserWayOut: the same for the caller's own files.
func TestP2D2_UserWayOut(t *testing.T) {
	const cd, rc, pip = "/home/u/.cargo/cooldown.toml", "/home/u/.npmrc", "/home/u/.config/pip/pip.conf"
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, tr *testfs.Tree) string // the path refused
		fix   func(t *testing.T, tr *testfs.Tree)
	}{
		{name: "XR1-4 edited after apply, then applied again",
			setup: func(t *testing.T, tr *testfs.Tree) string {
				tr.Dir("/home/u/.cargo", testfs.UID, testfs.UserGID, 0o755)
				tr.File(cd, cargoCooldownMarker+"\n[[allow.exact]]\nname = \"orig\"\n", testfs.UID, testfs.UserGID, 0o644)
				p2d2UserApply(t, tr)
				live, _ := tr.Read(cd)
				tr.File(cd, live+"\n[[allow.exact]]\nname = \"edited\"\n", testfs.UID, testfs.UserGID, 0o644)
				p2d2UserApply(t, tr)
				return cd
			},
			fix: func(t *testing.T, tr *testfs.Tree) {
				tr.File(cd, cargoCooldownMarker+"\n[[allow.exact]]\nname = \"orig\"\n", testfs.UID, testfs.UserGID, 0o644)
			}},
		{name: "P2D1-2 an edit inside sch's npmrc block",
			setup: func(t *testing.T, tr *testfs.Tree) string {
				p2d2UserApply(t, tr)
				cur, _ := tr.Read(rc)
				if !strings.Contains(cur, "\nignore-scripts=true\n") {
					t.Fatalf("setup: %q", cur)
				}
				tr.File(rc, strings.Replace(cur, "\nignore-scripts=true\n", "\nignore-scripts=false\n", 1)+"//registry.corp.invalid/:_authToken=NEW_TOK\n", testfs.UID, testfs.UserGID, 0o600)
				p2d2UserApply(t, tr, "--release-age-hours=72")
				return rc
			}},
		{name: "a file sch made, changed since",
			setup: func(t *testing.T, tr *testfs.Tree) string {
				p2d2UserApply(t, tr)
				cur, _ := tr.Read(pip)
				tr.File(pip, cur+"# mine\n", testfs.UID, testfs.UserGID, 0o644)
				return pip
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := xr1UserHost(t)
			dest := c.setup(t, tr)
			out := xr1RunUser(t, tr, "remove", "--home-only")
			if !strings.Contains(out, "EXIT 1") {
				t.Fatalf("remove did not refuse:\n%s", out)
			}
			p2d2Refused(t, tr, out, dest)
			if c.fix != nil {
				c.fix(t, tr)
			}
			before := p2d2Without(tr.Snapshot(), xr1UserRecDir)
			out = xr1RunUser(t, tr, "remove", "--home-only", "--forget="+dest)
			if !strings.Contains(out, "EXIT 0") || !strings.HasPrefix(p2d2Line(out, dest), "forgotten") {
				t.Fatalf("remove --forget=%s:\n%s", dest, out)
			}
			p2d2Same(t, before, p2d2Without(tr.Snapshot(), xr1UserRecDir))
			if rec, ok := tr.Read(xr1UserRec); ok && strings.Contains(rec, `"`+dest+`"`) {
				t.Errorf("%s is still in the record", dest)
			}
		})
	}
}

func p2d2UserApply(t *testing.T, tr *testfs.Tree, extra ...string) {
	t.Helper()
	if out := xr1RunUser(t, tr, append([]string{"apply", "--home-only"}, extra...)...); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("setup: apply %v:\n%s", extra, out)
	}
}

// A --forget path that is in neither record is refused, so a typo does not
// look like success.
func TestP2D2_ForgetUnknownPathRefused(t *testing.T) {
	tr := xr1UserHost(t)
	p2d2UserApply(t, tr)
	out := xr1RunUser(t, tr, "remove", "--home-only", "--forget=/home/u/.not-recorded")
	if !strings.Contains(out, "EXIT 1") || !strings.HasPrefix(p2d2Line(out, "/home/u/.not-recorded"), "refused") {
		t.Fatalf("remove --forget of a path in no record:\n%s", out)
	}
}

// TestHelperP2D2RootApply runs root-apply in this process as root on the
// tree args[0] with options args[1], after setting its own RLIMIT_FSIZE to
// args[2]:args[3] ("inf" for no limit) and lowering RLIMIT_CORE's soft limit
// to at most 1 MiB, as a caller could before sudo. It prints the exit code
// and RLIMIT_CORE after the run.
func TestHelperP2D2RootApply(t *testing.T) {
	args := testfs.ChildArgs(t)
	treeRoot, opts := args[0], args[1]
	lim := func(s string) uint64 {
		if s == "inf" {
			return unix.RLIM_INFINITY
		}
		n, _ := strconv.ParseUint(s, 10, 64)
		return n
	}
	newResolver = func() (*trust.Resolver, error) { return trust.Open(treeRoot) }
	selfExe = func() (*trust.Handle, error) {
		r, err := trust.Open(treeRoot)
		if err != nil {
			return nil, err
		}
		return r.OpenExec("/usr/local/bin/sch", trust.Root())
	}
	selfPath = func() (string, error) { return "/usr/local/bin/sch", nil }
	homeOf = func(int) (homes, error) { return homes{dir: "/root", jvm: "/root"}, nil }
	runRootHelper = func(string, root.Options, bool, io.Writer, io.Writer) error { return nil }
	var core unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &core); err == nil && core.Max > 0 {
		core.Cur = min(core.Max, 1<<20)
		unix.Setrlimit(unix.RLIMIT_CORE, &core)
	}
	if err := unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: lim(args[2]), Max: lim(args[3])}); err != nil {
		fmt.Println("CANNOT SET FSIZE:", err)
		return
	}
	code, out, errs := runSch(opts, "sch", "root-apply")
	unix.Getrlimit(unix.RLIMIT_CORE, &core)
	fmt.Printf("EXIT %d\nCORE %d %d\n%s%s", code, core.Cur, core.Max, out, errs)
}

func p2d2Child(t *testing.T, tr *testfs.Tree, opts, soft, hard string) string {
	t.Helper()
	out, err := testfs.RunAs(t, 0, 0, "TestHelperP2D2RootApply", tr.Path("/"), opts, soft, hard)
	t.Logf("child:\n%s", out)
	if err != nil && !strings.Contains(out, "EXIT ") {
		t.Fatalf("child: %v (killed by a signal?)", err)
	}
	return out
}

// p2d2Limit is a file size limit between the sizes of the two record files
// apply 1 wrote: on b187976 the first record write fits and the second does
// not.
func p2d2Limit(t *testing.T, tr *testfs.Tree) string {
	t.Helper()
	pub, _ := tr.Read(p2d2RecPath)
	priv, _ := tr.Read(p2d2Priv)
	if pub == "" || priv == "" {
		t.Fatal("setup: apply 1 wrote no record")
	}
	return strconv.Itoa((len(pub) + len(priv)) / 2)
}

// P2D1-1 (a): the root half kept the resource limits of whoever started
// sudo. A file size limit made its second record write fail. It now raises
// the limits it depends on before it writes anything, and sets RLIMIT_CORE to
// 0 so it never dumps a core.
func TestP2D2_1RootHalfResetsInheritedLimits(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0o640)
	p2d2RootApply(t, tr, p2d2Opts(48))
	out := p2d2Child(t, tr, p2d2Opts(72), p2d2Limit(t, tr), "inf")
	if !strings.Contains(out, "EXIT 0") {
		t.Fatalf("P2D1-1: root-apply under a caller's RLIMIT_FSIZE failed:\n%s", out)
	}
	if !strings.Contains(out, "\nCORE 0 0\n") {
		t.Errorf("P2D1-1: root-apply kept the caller's RLIMIT_CORE:\n%s", out)
	}
	code, rout := p2d2RootRemove(t)
	if code != 0 || tr.Exists(p2d2RecPath) || tr.Exists(p2d2Priv) {
		t.Fatalf("P2D1-1: remove after that apply: code %d\n%s", code, rout)
	}
	if got, _ := tr.Read("/etc/pip.conf"); got != p2d2Orig {
		t.Fatalf("P2D1-1: /etc/pip.conf after remove: %q", got)
	}
}

// P2D1-1 (a): a hard file size limit root cannot raise (no CAP_SYS_RESOURCE
// in the initial user namespace, as in a rootless container) is refused
// before anything is written; no signal kills the run. Real root raises it.
func TestP2D2_1HardFileSizeLimitRefusedBeforeAnyWrite(t *testing.T) {
	testfs.RequireRoot(t)
	tr := fakeHost(t)
	tr.File("/etc/pip.conf", p2d2Orig, 0, 0, 0o640)
	p2d2RootApply(t, tr, p2d2Opts(48))
	n := p2d2Limit(t, tr)
	snap := tr.Snapshot()
	out := p2d2Child(t, tr, p2d2Opts(72), n, n)
	switch {
	case strings.Contains(out, "EXIT 0"):
		t.Log("this root raised the hard limit (CAP_SYS_RESOURCE)")
	case strings.Contains(out, "EXIT 1") && strings.Contains(out, "file size limit"):
		tr.SameSnapshot(snap)
	default:
		t.Fatalf("P2D1-1: root-apply under a hard RLIMIT_FSIZE it cannot raise:\n%s", out)
	}
}
