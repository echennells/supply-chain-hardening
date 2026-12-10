//go:build linux

package root

// Controls for review 2d-product2-1 (P2D2-5, P2D2-6), root half. Each fails
// on 2aae22e and passes after the fix.

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// P2D2-5: decision 28 keeps out of the 0644 record the hash of a file some
// account other than root cannot read. The test asked only whether others
// may read it (and search each directory above), so a 0604 file, or a 0705
// directory above a 0644 one, put the hash in the 0644 record although the
// file's group could not read it. The rule is tested by the kernel: for each
// mode, every account in rootMatrixAccts (members of group 42 and not) tries
// to read the merged file, and its hash is in the 0644 record exactly when
// every one of them can. On 2aae22e, file 0604 and 0404 and directory 0705
// put the hash in the 0644 record.
func TestP2D2_5HashPublicOnlyWhenEveryAccountCanRead(t *testing.T) {
	// Here, not only in each case's tree: a case that skips counts nothing,
	// and the control below would fail for it.
	testfs.RequireRoot(t)
	const dest = "/usr/local/etc/npmrc"
	public := 0
	for _, c := range []struct{ file, dir uint32 }{
		{0o644, 0o755}, {0o604, 0o755}, {0o640, 0o755}, {0o444, 0o755}, {0o404, 0o755},
		{0o644, 0o705}, {0o644, 0o751}, {0o644, 0o711}, {0o644, 0o704},
	} {
		t.Run(fmt.Sprintf("file %04o dir %04o", c.file, c.dir), func(t *testing.T) {
			tr, ex := hostTree(t)
			tr.Dir("/usr/local/etc", 0, 42, c.dir)
			tr.File(dest, xr1NpmrcPassword("hunter2"), 0, 42, c.file)
			p2d2Apply(t, ex, Options{ReleaseAgeHours: 48, Configs: true, NpmGlobalPath: dest}, "apply")
			st, _ := tr.Stat(dest)
			all := true
			for who, got := range testfs.Readers(t, "TestReadersChild", rootMatrixAccts, []string{tr.Path(dest)}) {
				if got != "1" {
					all = false
					t.Logf("%s cannot read it", who)
				}
			}
			pub, _ := tr.Read(recordAbs)
			inPub := strings.Contains(pub, p2d2Sum(tr, dest))
			if inPub != all {
				t.Fatalf("P2D2-5: merged file %04o gid %d under a %04o directory: every account reads it: %v; its hash in the 0644 record: %v",
					st.Mode&0o7777, st.Gid, c.dir, all, inPub)
			}
			if priv, _ := tr.Read(privAbs); !strings.Contains(priv, p2d2Sum(tr, dest)) {
				t.Fatalf("CONTROL: the private record does not hold the sha256 of %s", dest)
			}
			if inPub {
				public++
			}
		})
	}
	if public == 0 {
		t.Fatal("CONTROL: no case put the hash in the 0644 record")
	}
}

// P2D2-6: report.Print quotes a whole line that is not printable ASCII, so
// for a path with any other byte the way out it printed (sch remove
// --forget=<path>) named a path that is not the file's; a path with a space
// split into two words. Each printed way out is now one shell word that bash
// reads back as the recorded path, byte for byte. Asked of a real bash.
func TestP2D2_6WayOutReadsBackAsThePath(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash to read the printed command back")
	}
	for _, dest := range []string{
		"/etc/pip.conf",
		"/home/u/.config/pip/pip.conf",
		"/Users/u/Library/Application Support/go/env",
		"/home/u/it's/x",
		"/home/u/café/pip.conf",
		"/home/u/\xe9\xff/x",
		"/home/u/a\nb/x",
		"/home/u/$(id)`id`!x\\y\"z/x",
		"/home/u/‮/x",
	} {
		entry := RecordEntry{Prior: PriorBackup, Backup: "x.1.2026-12-09@00:00:00~"}
		for _, detail := range []string{
			Refusal(dest, dest+": "+WhatChanged, entry, nil),
			ForgetNotRefused(dest, report.Result{Outcome: "would restore", Detail: "restored from " + dest + ".1~"}),
		} {
			var b bytes.Buffer
			report.Print(&b, []report.Result{{Op: opRemoveFile, Dest: dest, Outcome: report.Refused, Detail: detail}})
			line := strings.TrimSuffix(b.String(), "\n")
			if !report.Printable(line) {
				t.Fatalf("%q: the printed line is not printable ASCII: %q", dest, line)
			}
			word := ""
			for _, f := range []string{"then run sch remove ", "Run sch remove without "} {
				if _, rest, ok := strings.Cut(line, f); ok {
					word, _, _ = strings.Cut(rest, " (it drops")
					word, _, _ = strings.Cut(word, " to let remove handle it")
				}
			}
			if !strings.HasPrefix(word, "--forget=") {
				t.Fatalf("%q: no way out found in %q", dest, line)
			}
			out, err := exec.Command(bash, "--norc", "--noprofile", "-c", "printf '%s' "+word).Output()
			if err != nil {
				t.Fatalf("%q: bash -c 'printf %%s %s': %v", dest, word, err)
			}
			if string(out) != "--forget="+dest {
				t.Fatalf("P2D2-6: the printed way out %s reads back in bash as %q, not --forget=%q\n%s", word, out, dest, line)
			}
		}
	}
	// CONTROL: the check reads back what the shell prints.
	if out, _ := exec.Command(bash, "-c", `printf '%s' $'a\x27b'`).Output(); string(out) != "a'b" {
		t.Fatalf("CONTROL: bash read $'a\\x27b' as %q", out)
	}
}
