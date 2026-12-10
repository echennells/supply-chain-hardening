//go:build darwin

package plan

// 2d-macos-acl2 (review-2d-macos-acl-1), the user half as uid 1000 on APFS.
// MAC1-1 (decision 31): under a home whose new files and directories inherit
// "daemon may read", a 0644 config is written and a 0600 file is refused, a
// dry run saying so first, also for a file in a directory the run makes.
// MAC1-5: a directory the run made for nothing but refused files is removed
// again. MAC1-4: the command the refusal gives clears it. MAC1-2: a home whose
// entries are deny-only converges: a second run changes nothing. Only what
// f12dc00 had is used, so these run against it as the CONTROL.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// TestHelperStepsDarwin runs as uid 1000: args tree, "dry" or "real", then
// "<op>|<dest>|<mode>" with op w (write "x=1"), d (ensure_dir) or m (merge
// npmrc). It prints the results and the directories it made.
func TestHelperStepsDarwin(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	var steps []Step
	for _, l := range args[2:] {
		f := strings.Split(l, "|")
		switch f[0] {
		case "w":
			steps = append(steps, wf(f[1], "x=1\n", userOwner, f[2]))
		case "d":
			steps = append(steps, mkdirStep(f[1], userOwner, f[2]))
		case "m":
			steps = append(steps, Step{Op: MergeNpmrc, Dest: f[1], Owner: userOwner, Mode: f[2], Reason: "npmrc",
				Content: str("; Managed by ansible-supply-chain-security\nignore-scripts=true\n")})
		}
	}
	ex := &Executor{Resolver: r, Policy: trust.User(os.Getuid()), UID: os.Getuid(), GID: os.Getgid(), DryRun: args[1] == "dry"}
	j, _ := json.Marshal(ex.Apply(&Plan{Schema: Schema, Steps: steps}))
	c, _ := json.Marshal(ex.CreatedDirs)
	fmt.Println("RESULTS " + string(j))
	fmt.Println("CREATED " + string(c))
}

func runSteps(t *testing.T, tr *testfs.Tree, mode string, steps ...string) ([]report.Result, []string) {
	t.Helper()
	out, _ := testfs.RunAs(t, u, testfs.UserGID, "TestHelperStepsDarwin", append([]string{tr.Root, mode}, steps...)...)
	var rs []report.Result
	var made []string
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "RESULTS "); ok {
			json.Unmarshal([]byte(v), &rs)
		}
		if v, ok := strings.CutPrefix(l, "CREATED "); ok {
			json.Unmarshal([]byte(v), &made)
		}
	}
	if len(rs) != len(steps) {
		t.Fatalf("%s: %d results for %d steps:\n%s", mode, len(rs), len(steps), out)
	}
	return rs, made
}

var planWayOut = regexp.MustCompile(`remove that entry with: chmod -a# (\d+) (\S+)`) // uid 1000: no sudo

func TestUserHalfDecision31Darwin(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/read", u, testfs.UserGID, 0o755)
	if out, err := exec.Command("/bin/chmod", "+a", "user:daemon allow read,file_inherit,directory_inherit", tr.Path("/home/u/read")).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	steps := []string{
		"w|/home/u/read/conf|0644",    // written: daemon may read it by its mode anyway
		"w|/home/u/read/tok|0600",     // refused
		"d|/home/u/read/new|0755",     // made, then removed again
		"w|/home/u/read/new/tok|0600", // refused: it inherits through new
		"d|/home/u/read/new2|0700",    // kept: a file in it is written
		"w|/home/u/read/new2/conf|0644",
	}
	refusedAt := []int{1, 3}
	for _, mode := range []string{"dry", "real"} {
		rs, made := runSteps(t, tr, mode, steps...)
		for k, r := range rs {
			want := !slices.Contains(refusedAt, k)
			if got := r.Outcome != report.Refused; got != want {
				t.Errorf("%s %s: %s %q; want written %v", mode, r.Dest, r.Outcome, r.Detail, want)
			}
			if !want && !strings.Contains(r.Detail, "would inherit") {
				t.Errorf("%s %s: %q; want the inherited entry named", mode, r.Dest, r.Detail)
			}
		}
		if m := planWayOut.FindStringSubmatch(rs[3].Detail); m == nil || m[1] != "0" || m[2] != "/home/u/read" {
			t.Errorf("%s %s: %q; want the way out on /home/u/read, where the entry is", mode, rs[3].Dest, rs[3].Detail)
		}
		if mode == "dry" {
			if tr.Exists("/home/u/read/conf") {
				t.Fatal("the dry run wrote")
			}
			continue
		}
		if rs[2].Outcome != "unchanged" || !strings.Contains(rs[2].Detail, "removed again") {
			t.Errorf("real %s: %s %q; want made, then removed again", rs[2].Dest, rs[2].Outcome, rs[2].Detail)
		}
		if got := tr.Entries("/home/u/read"); !slices.Equal(got, []string{"conf", "new2"}) {
			t.Errorf("/home/u/read holds %v; want conf and new2 only", got)
		}
		if !slices.Equal(made, []string{"/home/u/read/new2"}) {
			t.Errorf("CreatedDirs %v; want only /home/u/read/new2", made)
		}
	}
	// MAC1-4: the way out the refusal gives, on the directory it names.
	rs, _ := runSteps(t, tr, "real", steps[1])
	m := planWayOut.FindStringSubmatch(rs[0].Detail)
	if m == nil || m[2] != "/home/u/read" {
		t.Fatalf("no way out naming /home/u/read in %q", rs[0].Detail)
	}
	if out, err := exec.Command("/bin/chmod", "-a#", m[1], tr.Path(m[2])).CombinedOutput(); err != nil {
		t.Fatalf("chmod -a# %s: %v %s", m[1], err, out)
	}
	rs, _ = runSteps(t, tr, "real", steps[1:4]...)
	for _, r := range rs {
		if r.Outcome == report.Refused {
			t.Errorf("after the way out, %s: %q", r.Dest, r.Detail)
		}
	}
	daemon := []testfs.Account{{Name: "daemon", UID: 1, GID: 1, Groups: []uint32{}}}
	if got := testfs.Readers(t, "TestReadersChildDarwin", daemon, []string{tr.Path("/home/u/read/tok"), tr.Path("/home/u/read/new/tok")}); got["daemon"] != "00" {
		t.Errorf("daemon reads the 0600 files: %s", got["daemon"])
	}
}

// MAC1-2: a home whose entries are deny-only: the second run changes nothing.
func TestUserHalfDenyHomeConvergesDarwin(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	tr.File("/home/u/npmrc", "//r.example/:_authToken=DENY_HOME_TOKEN\n", u, testfs.UserGID, 0o600)
	if out, err := exec.Command("/bin/chmod", "+a", "user:daemon deny read,file_inherit,directory_inherit", tr.Path("/home/u")).CombinedOutput(); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	steps := []string{"d|/home/u/.config|0700", "d|/home/u/.config/pip|0755", "w|/home/u/.config/pip/pip.conf|0644", "m|/home/u/npmrc|0600"}
	for run := 1; run <= 2; run++ {
		rs, _ := runSteps(t, tr, "real", steps...)
		for _, r := range rs {
			switch {
			case r.Outcome == report.Refused:
				t.Errorf("run %d %s: refused %q", run, r.Dest, r.Detail)
			case run == 2 && report.Changes(r.Outcome):
				t.Errorf("run %d %s: %s %q; want unchanged", run, r.Dest, r.Outcome, r.Detail)
			}
		}
	}
	if b, _ := tr.Read("/home/u/npmrc"); !strings.Contains(b, "DENY_HOME_TOKEN") {
		t.Error("token not kept")
	}
}
