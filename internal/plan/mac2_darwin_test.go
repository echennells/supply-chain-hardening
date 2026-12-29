//go:build darwin

package plan

// Phase 2D end-state round, MAC2-1 (review-2d-macos-acl2-1; Eric chose
// option (a)). Under a home with an inheritable read entry, the directories a
// real run makes take the entry and pass it on to every file made in them
// later, by sch or by another tool. With the first refusal for an inherited
// entry, the run lists each directory it made that passes such an entry on,
// with its own chmod -N command. After every command the refusal prints is
// run, a 0600 file another tool makes in those directories, or in a directory
// it makes there, carries no inherited allow entry, and daemon cannot read it.
//
// It uses only what cbc61de had, so it runs there as the CONTROL, where it
// fails: no directory is listed, and daemon reads the other tool's files.

import (
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

var (
	mac2AnyWayOut = regexp.MustCompile(`chmod (-a# \d+|-N) ('[^']*'|\$'[^']*'|[^\s;]+)`)
	mac2DirWayOut = regexp.MustCompile(`chmod -N ('[^']*'|\$'[^']*'|[^\s;]+)`)
)

// TestHelperMAC2OtherToolDarwin runs as uid 1000, as another tool would:
// args are directories; in each it makes a 0600 secret, and a 0700
// directory with a 0600 secret in it. It prints nothing on success.
func TestHelperMAC2OtherToolDarwin(t *testing.T) {
	for _, d := range testfs.ChildArgs(t) {
		if err := os.WriteFile(filepath.Join(d, "tool-secret"), []byte("TOOL_TOKEN\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(d, "tool-dir"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "tool-dir", "tool-secret"), []byte("TOOL_TOKEN\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// mac2Exposed reports, for a file made by another tool, whether it carries an
// ACL entry that reaches past its 0600 mode (decision 31's judge).
func mac2Exposed(t *testing.T, path string) bool {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	defer unix.Close(fd)
	why, _, err := trust.FileACL(fd, 0o600)
	return err != nil || why != trust.ACLFine
}

func TestMAC2_1MadeDirsListedDarwin(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	if out, err := mac2Run("/bin/chmod", "+a", "user:daemon allow read,file_inherit,directory_inherit", tr.Path("/home/u")); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	steps := []string{
		"d|/home/u/.cargo|0755",
		"w|/home/u/.cargo/config.toml|0644",
		"d|/home/u/.config|0700",
		"d|/home/u/.config/pip|0755",
		"w|/home/u/.config/pip/pip.conf|0644",
		"m|/home/u/.npmrc|0600", // refused: the first refusal for an inherited entry
	}
	made := []string{"/home/u/.cargo", "/home/u/.config", "/home/u/.config/pip"}

	rs, created := runSteps(t, tr, "real", steps...)
	if !slices.Equal(created, made) {
		t.Fatalf("CreatedDirs %v; want %v", created, made)
	}
	npmrc := rs[5]
	if npmrc.Outcome != report.Refused {
		t.Fatalf("%s: %s %q; want refused", npmrc.Dest, npmrc.Outcome, npmrc.Detail)
	}
	var listed []string
	for _, m := range mac2DirWayOut.FindAllStringSubmatch(npmrc.Detail, -1) {
		listed = append(listed, m[1])
	}
	if !slices.Equal(listed, made) {
		t.Errorf("MAC2-1: the refusal lists %v with chmod -N; want each directory the run made: %v\n%s", listed, made, npmrc.Detail)
	}
	for _, r := range rs[:5] {
		if r.Outcome == report.Refused {
			t.Errorf("%s: refused %q", r.Dest, r.Detail)
		}
		if strings.Contains(r.Detail, "chmod -N") {
			t.Errorf("%s: the list is on a line that is not the first refusal: %q", r.Dest, r.Detail)
		}
	}

	// Every command the refusal prints, as printed.
	cmds := mac2AnyWayOut.FindAllStringSubmatch(npmrc.Detail, -1)
	if len(cmds) == 0 {
		t.Fatalf("no command in %q", npmrc.Detail)
	}
	for _, m := range cmds {
		args := append(strings.Fields(m[1]), tr.Path(m[2]))
		if out, err := mac2Run("/bin/chmod", args...); err != nil {
			t.Fatalf("chmod %v: %v %s", args, err, out)
		}
	}

	// Another tool then writes its own secrets in the directories sch made.
	var hosts []string
	for _, d := range made {
		hosts = append(hosts, tr.Path(d))
	}
	if out, err := testfs.RunAs(t, u, testfs.UserGID, "TestHelperMAC2OtherToolDarwin", hosts...); err != nil {
		t.Fatalf("the other tool: %v\n%s", err, out)
	}
	var secrets []string
	for _, h := range hosts {
		secrets = append(secrets, filepath.Join(h, "tool-secret"), filepath.Join(h, "tool-dir", "tool-secret"))
	}
	for _, s := range secrets {
		if mac2Exposed(t, s) {
			ls, _ := mac2Run("/bin/ls", "-le", s)
			t.Errorf("MAC2-1: after every printed command, %s carries an entry past its 0600 mode:\n%s", s, ls)
		}
	}
	daemon := []testfs.Account{{Name: "daemon", UID: 1, GID: 1, Groups: []uint32{}}}
	if got := testfs.Readers(t, "TestReadersChildDarwin", daemon, secrets); strings.Contains(got["daemon"], "1") {
		t.Errorf("MAC2-1: daemon reads another tool's 0600 secrets (%v): %s", secrets, got["daemon"])
	}

	// The next run converges: the ~/.npmrc is written, the rest is unchanged.
	rs, _ = runSteps(t, tr, "real", steps...)
	for _, r := range rs {
		if r.Outcome == report.Refused {
			t.Errorf("after the commands, %s: refused %q", r.Dest, r.Detail)
		}
	}
}

// A run with no refusal lists nothing, even where its directories took an
// entry (a home whose entry is deny-only): the list comes with a refusal.
func TestMAC2_1NoRefusalNoListDarwin(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	tr.Dir("/home/u", u, testfs.UserGID, 0o755)
	if out, err := mac2Run("/bin/chmod", "+a", "user:daemon deny read,file_inherit,directory_inherit", tr.Path("/home/u")); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	rs, _ := runSteps(t, tr, "real", "d|/home/u/.cargo|0755", "w|/home/u/.cargo/config.toml|0644", "m|/home/u/.npmrc|0600")
	for _, r := range rs {
		if r.Outcome == report.Refused || strings.Contains(r.Detail, "chmod -N") {
			t.Errorf("%s: %s %q", r.Dest, r.Outcome, r.Detail)
		}
	}
}

// MAC2-4: a home whose name holds bytes outside printable ASCII. The refusal
// stays printable ASCII, so report.Print prints it as it is, and its command
// works pasted into zsh as printed; the next run writes the file. On cbc61de
// the line held the raw bytes, and report.Quote escaped all of it.
func TestMAC2_4NonASCIIHomeWayOutDarwin(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home")
	home := "/home/j\xc3\xb6s\xc3\xa9 'u'"
	tr.Dir(home, u, testfs.UserGID, 0o755)
	if out, err := mac2Run("/bin/chmod", "+a", "user:daemon allow read,file_inherit,directory_inherit", tr.Path(home)); err != nil {
		t.Fatalf("chmod +a: %v %s", err, out)
	}
	step := "m|" + home + "/.npmrc|0600"
	rs, _ := runSteps(t, tr, "real", step)
	d := rs[0].Detail
	if rs[0].Outcome != report.Refused {
		t.Fatalf("%s %q; want refused", rs[0].Outcome, d)
	}
	if !report.Printable(d) {
		t.Errorf("MAC2-4: the refusal is not printable ASCII, so it is printed as one Go string: %q", d)
	}
	m := regexp.MustCompile(`remove that entry with: chmod -a# (\d+) (\$'[^']*'|'[^']*'|[^\s;]+)`).FindStringSubmatch(d)
	if m == nil {
		t.Fatalf("no way out in %q", d)
	}
	// As the person pastes it, from the tree's root ("." in front keeps the
	// word as printed, quoted or not).
	cmd := osexec.Command("/bin/zsh", "-f", "-c", "chmod -a# "+m[1]+" ."+m[2])
	cmd.Dir = tr.Root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("MAC2-4: the printed command fails in zsh: %v %s\n%q", err, out, d)
	}
	if rs, _ = runSteps(t, tr, "real", step); rs[0].Outcome == report.Refused {
		t.Errorf("after the printed command: refused %q", rs[0].Detail)
	}
}

func mac2Run(name string, args ...string) (string, error) {
	out, err := osexec.Command(name, args...).CombinedOutput()
	return string(out), err
}
