//go:build darwin

package plan

// The macOS ACL round (2d-macos-acl), the user half (uid 1000) on a real
// APFS volume. Before this round it saw no ACL (the xattr it was read from
// answers EPERM to anyone but root), so its npmrc merge (1) dropped a file's
// own entries, and a 0644 file that denied daemon became readable by daemon,
// and (2) wrote a token file into a directory whose new files inherit "daemon
// may read", where the 0600 result was readable by daemon. Both are refused
// now; who can read each file is asked of the kernel before and after. Since
// 2d-macos-acl2 a directory whose new files inherit only a deny entry merges
// (MAC1-2), and the new file carries the deny again.

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestReadersChildDarwin(t *testing.T) { testfs.ReadersChild(t) }

// TestHelperMergeDarwin runs as uid 1000: args tree, then "<dest>:<step mode>"...
func TestHelperMergeDarwin(t *testing.T) {
	args := testfs.ChildArgs(t)
	r, err := trust.Open(args[0])
	if err != nil {
		t.Fatal(err)
	}
	var steps []Step
	for _, l := range args[1:] {
		dest, mode, _ := strings.Cut(l, ":")
		steps = append(steps, Step{Op: MergeNpmrc, Dest: dest, Owner: userOwner, Mode: mode, Reason: "npmrc",
			Content: str("; Managed by ansible-supply-chain-security\nignore-scripts=true\n")})
	}
	ex := &Executor{Resolver: r, Policy: trust.User(os.Getuid()), UID: os.Getuid(), GID: os.Getgid()}
	j, _ := json.Marshal(ex.Apply(&Plan{Schema: Schema, Steps: steps}))
	fmt.Println("RESULTS " + string(j))
}

func TestUserMergeKeepsMacACLs(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	const tok = "MACOS_ACL_USER_TOKEN"
	cases := []struct {
		dir, mode, why string
		fileMode       uint32
	}{
		{"inherit", "0600", "would inherit entry 0", 0o600},
		{"inheritdeny", "0600", "", 0o600}, // 2d-macos-acl2, MAC1-2: deny entries are kept
		{"acl", "0644", "has ACL entries a rewrite would not keep", 0o644},
		{"plain", "0600", "", 0o600},
	}
	var paths, args []string
	for _, c := range cases {
		tr.Dir("/home/u/"+c.dir, u, testfs.UserGID, 0o755)
		tr.File("/home/u/"+c.dir+"/npmrc", "//r.example/:_authToken="+tok+"\n", u, testfs.UserGID, c.fileMode)
		paths = append(paths, tr.Path("/home/u/"+c.dir+"/npmrc"))
		args = append(args, "/home/u/"+c.dir+"/npmrc:"+c.mode)
	}
	// After the files, so each has no entry of its own unless given one.
	for ace, p := range map[string]string{
		"user:daemon allow read,file_inherit": "/home/u/inherit",
		"user:daemon deny read,file_inherit":  "/home/u/inheritdeny",
		"user:daemon deny read":               "/home/u/acl/npmrc",
	} {
		if out, err := exec.Command("/bin/chmod", "+a", ace, tr.Path(p)).CombinedOutput(); err != nil {
			t.Fatalf("chmod +a %q: %v %s", ace, err, out)
		}
	}
	daemon := []testfs.Account{{Name: "daemon", UID: 1, GID: 1, Groups: []uint32{}}}
	before := testfs.Readers(t, "TestReadersChildDarwin", daemon, paths)
	if before["daemon"] != "0000" {
		t.Fatalf("CONTROL: daemon reads before the merge: %s", before["daemon"])
	}
	out, _ := testfs.RunAs(t, u, testfs.UserGID, "TestHelperMergeDarwin", append([]string{tr.Root}, args...)...)
	i := strings.Index(out, "RESULTS ")
	if i < 0 {
		t.Fatalf("merge child: %s", out)
	}
	line, _, _ := strings.Cut(out[i+len("RESULTS "):], "\n")
	var rs []report.Result
	if err := json.Unmarshal([]byte(line), &rs); err != nil || len(rs) != len(cases) {
		t.Fatalf("merge child: %v, %d results\n%s", err, len(rs), out)
	}
	for k, r := range rs {
		c := cases[k]
		switch {
		case c.why != "" && (r.Outcome != report.Refused || !strings.Contains(r.Detail, c.why)):
			t.Errorf("%s: %s %q; want refused (%s)", c.dir, r.Outcome, r.Detail, c.why)
		case c.why == "" && r.Outcome == report.Refused:
			t.Errorf("%s (CONTROL): refused: %s", c.dir, r.Detail)
		}
		if b, _ := tr.Read("/home/u/" + c.dir + "/npmrc"); !strings.Contains(b, tok) {
			t.Errorf("%s: token not kept", c.dir)
		}
	}
	if got := tr.Entries("/home/u/inherit"); !slices.Equal(got, []string{"npmrc"}) {
		t.Errorf("/home/u/inherit holds %v; want only npmrc (no copy, no temporary file)", got)
	}
	if after := testfs.Readers(t, "TestReadersChildDarwin", daemon, paths); after["daemon"] != before["daemon"] {
		t.Errorf("daemon reads %s after the merge, %s before (inherit, inheritdeny, acl, plain)", after["daemon"], before["daemon"])
	}
}
