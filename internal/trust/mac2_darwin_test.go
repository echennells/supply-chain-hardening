//go:build darwin

package trust_test

// Phase 2D end-state round, MAC2-4 (review-2d-macos-acl2-1): the trust
// walk's refusal of a directory whose ACL lets another account write named no
// entry and gave no command, unlike every other ACL refusal. It now names the
// entry as ls -le numbers it and the command that removes it, and the command
// works as printed: also for a path with bytes outside printable ASCII, where
// the whole line used to be escaped as one Go string that no shell reads.
//
// Only what cbc61de had is used, so these run there as the CONTROL, where
// both fail (no entry named, no command).

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

var walkWayOut = regexp.MustCompile(`remove that entry with: (sudo )?chmod -a# (\d+) ('[^']*'|\$'[^']*'|\S+)`)

// mac2Paste runs the printed command in the tree b, as a person pastes it
// into zsh (macOS's login shell). The paths a refusal prints are where the
// trust walk found them, from the resolver's root b, so the command runs with
// b as its directory and "." in front of the path word: the word stays
// exactly as printed, quoted or not.
func mac2Paste(t *testing.T, b, n, word string) {
	t.Helper()
	cmd := exec.Command("/bin/zsh", "-f", "-c", "chmod -a# "+n+" ."+word)
	cmd.Dir = b
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the printed command (chmod -a# %s %s) fails in zsh: %v %s", n, word, err, out)
	}
}

func mac2WalkCase(t *testing.T, dirName string) {
	b := callerTree(t)
	mkdirs(t, b, dirName)
	mkfile(t, b+"/"+dirName+"/f", 0o644)
	// Entry 0 is a deny entry (kept), entry 1 the allow entry that refuses:
	// chmod +a puts deny entries first.
	chmodPlusA(t, "user:daemon allow add_file", b+"/"+dirName)
	chmodPlusA(t, "user:daemon deny read", b+"/"+dirName)
	r, err := trust.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	h, err := r.OpenFile("/"+dirName+"/f", callerPolicy())
	if err == nil {
		h.Close()
		t.Fatal("CONTROL: a directory whose ACL lets daemon add files is not refused")
	}
	msg := err.Error()
	if !strings.Contains(msg, "ACL that lets others write") {
		t.Fatalf("CONTROL: refused for another reason: %v", err)
	}
	if !report.Printable(msg) {
		t.Errorf("MAC2-4: the refusal is not printable ASCII, so report.Quote escapes the whole line and its command cannot be pasted: %q", msg)
	}
	m := walkWayOut.FindStringSubmatch(msg)
	if m == nil {
		t.Fatalf("MAC2-4: the walk's refusal names no entry and no command: %s", msg)
	}
	if m[2] != "1" {
		t.Errorf("MAC2-4: the refusal names entry %s; ls -le numbers the allow entry 1:\n%s", m[2], msg)
	}
	if want := os.Geteuid() == 0; (m[1] != "") != want {
		t.Errorf("MAC2-4: sudo in front %v; want %v (euid %d owns the directory)", m[1] != "", want, os.Geteuid())
	}
	mac2Paste(t, b, m[2], m[3])
	h, err = r.OpenFile("/"+dirName+"/f", callerPolicy())
	if err != nil {
		t.Fatalf("after the printed command: %v", err)
	}
	h.Close()
}

func TestMAC2_4WalkRefusalNamesEntryAndWayOut(t *testing.T) { mac2WalkCase(t, "w") }

func TestMAC2_4WalkRefusalNonASCIIPath(t *testing.T) { mac2WalkCase(t, "w j\xc3\xb6s\xc3\xa9 'q'") }
