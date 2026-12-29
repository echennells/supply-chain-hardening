//go:build linux || darwin || windows

package plan

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const fix1Secret = "npm_S3C2_1_USER_SECRET"

// TestHelperMergeNpmrcModes runs as testfs.RunAs's child (uid 1000, no
// supplementary groups): it merges our block into /home/u/g/<name> for each
// "<name>:<step mode>" argument, as sch apply's user half does for a
// user-owned npm global config (step mode "0644") or ~/.npmrc ("0600").
func TestHelperMergeNpmrcModes(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	ex := &Executor{Resolver: r, Policy: trust.User(os.Getuid()), UID: os.Getuid(), GID: os.Getgid()}
	var steps []Step
	for _, a := range args[1:] {
		name, mode, _ := strings.Cut(a, ":")
		steps = append(steps, Step{Op: MergeNpmrc, Dest: "/home/u/g/" + name, Owner: userOwner, Mode: mode, Reason: "npmrc",
			Content: str("; Managed by ansible-supply-chain-security\nignore-scripts=true\n")})
	}
	b, _ := json.Marshal(ex.Apply(&Plan{Schema: Schema, Steps: steps}))
	println("RESULTS " + string(b))
}

// S3C2-1 and S3C2-3(b) (rule 1.9), the user half: an npmrc it merges keeps
// its other lines, a token included, so nobody may read the new file who could
// not read the old one. A user-owned npm global config (step mode 0644) keeps
// its group and a narrower mode; a group the user is not in cannot be kept,
// so it loses its group bits unless everyone could read the file anyway (v2's
// ucf_put). ~/.npmrc (step mode 0600) ends 0600 as in v2. The 0600 case is
// the CONTROL for the old "keep 0600" rule; 0644 is the CONTROL that nothing
// is narrowed for no reason. A second run changes nothing.
func TestMergeNpmrcNeverWidensReaders(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	tr.Dir("/home/u/g", u, testfs.UserGID, 0o755)
	cases := []struct {
		name, stepMode string
		mode           uint32
		gid            int
		wantMode       uint32
		wantGID        int
	}{
		{"g640own", "0644", 0o640, testfs.UserGID, 0o640, testfs.UserGID},
		{"g640other", "0644", 0o640, testfs.OtherGID, 0o600, testfs.UserGID}, // not the user's group
		{"g440", "0644", 0o440, testfs.UserGID, 0o440, testfs.UserGID},
		{"g604other", "0644", 0o604, testfs.OtherGID, 0o600, testfs.UserGID}, // its group could not read it (S3C2R2-4)
		{"g644other", "0644", 0o644, testfs.OtherGID, 0o644, testfs.UserGID}, // everyone could read it already
		{"g600", "0644", 0o600, testfs.UserGID, 0o600, testfs.UserGID},       // CONTROL, S3C2-3(b)
		{"g644", "0644", 0o644, testfs.UserGID, 0o644, testfs.UserGID},       // CONTROL
		{".npmrc", "0600", 0o644, testfs.UserGID, 0o600, testfs.UserGID},     // ~/.npmrc: 0600 (v2)
	}
	var args []string
	for _, c := range cases {
		tr.File("/home/u/g/"+c.name, "//r.example/:_authToken="+fix1Secret+"\n", u, c.gid, c.mode)
		args = append(args, c.name+":"+c.stepMode)
	}
	for run := 1; run <= 2; run++ {
		out, _ := testfs.RunAs(t, u, testfs.UserGID, "TestHelperMergeNpmrcModes", append([]string{tr.Root}, args...)...)
		rs := childResults(t, out)
		if len(rs) != len(cases) {
			t.Fatalf("run %d: %d results for %d cases:\n%s", run, len(rs), len(cases), out)
		}
		for i, c := range cases {
			p := "/home/u/g/" + c.name
			want := "replaced"
			if run == 2 {
				want = "unchanged"
			}
			if rs[i].Outcome != want || strings.Contains(rs[i].Detail, fix1Secret) {
				t.Errorf("%s run %d: %s %q; want %s", c.name, run, rs[i].Outcome, rs[i].Detail, want)
				continue
			}
			st, _ := tr.Stat(p)
			if uint32(st.Mode)&0o7777 != c.wantMode || int(st.Gid) != c.wantGID || st.Uid != u {
				t.Errorf("%s (%04o gid %d) run %d: ended %04o %d:%d; want %04o %d:%d",
					c.name, c.mode, c.gid, run, st.Mode&0o7777, st.Uid, st.Gid, c.wantMode, u, c.wantGID)
			}
			if b, _ := tr.Read(p); !strings.Contains(b, fix1Secret) {
				t.Errorf("%s: CONTROL: the token was not kept:\n%s", c.name, b)
			}
		}
	}
}

// The same rule when root is the invoker (its own files, in its own process):
// root may keep any group, so a 0640 file of group 42 stays 0640 group 42.
func TestMergeNpmrcRootKeepsGroup(t *testing.T) {
	testfs.NotOnWindows(t, "sch never works as the system there, and a file has no group that counts")
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/r", 0, 0, 0o755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, c := range []struct{ mode, want uint32 }{{0o640, 0o640}, {0o604, 0o604}, {0o600, 0o600}, {0o644, 0o644}} {
		p := fmt.Sprintf("/home/r/npmrc-%04o", c.mode)
		tr.File(p, "//r.example/:_authToken="+fix1Secret+"\n", 0, 42, c.mode)
		step := Step{Op: MergeNpmrc, Dest: p, Content: str("; Managed by ansible-supply-chain-security\nignore-scripts=true\n"),
			Owner: &Owner{UID: 0, GID: 0}, Mode: "0644", Reason: "g"}
		ex := &Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0}
		rs := ex.Apply(&Plan{Schema: Schema, Steps: []Step{step}})
		wantOutcomes(t, rs, "replaced")
		st, _ := tr.Stat(p)
		if uint32(st.Mode)&0o7777 != c.want || st.Gid != 42 {
			t.Fatalf("%s: ended %04o gid %d; want %04o gid 42", p, st.Mode&0o7777, st.Gid, c.want)
		}
	}
}
