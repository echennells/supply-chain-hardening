//go:build linux

package main

// Controls for review xr1-fixes-1 (XF1-1, XF1-6) and review phase2c-3
// (P2C3-1), user half. Each fails on c54db4e and passes after the fix, so
// this file uses only what c54db4e already had.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

func xf1Line(out, dest string) string {
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, dest) {
			line = l
		}
	}
	return line
}

func xf1UserCopies(tr *testfs.Tree, dir, prefix string) map[string]string {
	out := map[string]string{}
	for _, n := range tr.Entries(dir) {
		if strings.HasPrefix(n, prefix) {
			c, _ := tr.Read(dir + "/" + n)
			out[c] = n
		}
	}
	return out
}

// XF1-1, user half: XR1-4's refusal for ~/.cargo/cooldown.toml never
// cleared. Once the person has put back a version by hand, remove leaves the
// file and its copies and drops the entry; once only the edited copy is gone,
// it puts back the one from before sch. An unrelated edit is still refused,
// and the refusal says how it ends.
func TestXF1_1UserEditedBackupsRefusalEnds(t *testing.T) {
	const cd = "/home/u/.cargo/cooldown.toml"
	for _, c := range []struct {
		name         string
		act          func(tr *testfs.Tree, live, edited, b1, b2 string)
		wantFile     func(orig, live, edited string) string
		wantWord     string
		keepB1       bool
		keepB2       bool
		wantRecord   bool
		wantInDetail string
	}{
		{name: "put back the edited version",
			act: func(tr *testfs.Tree, live, edited, b1, b2 string) {
				tr.File(cd, edited, testfs.UID, testfs.UserGID, 0o644)
			},
			wantFile: func(orig, live, edited string) string { return edited }, wantWord: "unchanged", keepB1: true, keepB2: true, wantInDetail: "put back by hand"},
		{name: "deleted the edited copy",
			act:      func(tr *testfs.Tree, live, edited, b1, b2 string) { os.Remove(tr.Path("/home/u/.cargo/" + b2)) },
			wantFile: func(orig, live, edited string) string { return orig }, wantWord: "restored", wantInDetail: "restored from"},
		{name: "an unrelated edit",
			act: func(tr *testfs.Tree, live, edited, b1, b2 string) {
				tr.File(cd, live+"\n# unrelated\n", testfs.UID, testfs.UserGID, 0o644)
			},
			wantFile: func(orig, live, edited string) string { return live + "\n# unrelated\n" }, wantWord: "refused", keepB1: true, keepB2: true, wantRecord: true, wantInDetail: "delete both copies"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := xr1UserHost(t)
			tr.Dir("/home/u/.cargo", testfs.UID, testfs.UserGID, 0o755)
			orig := cargoCooldownMarker + "\n[[allow.exact]]\nname = \"orig\"\n"
			tr.File(cd, orig, testfs.UID, testfs.UserGID, 0o644)
			if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
				t.Fatalf("apply 1:\n%s", out)
			}
			live, _ := tr.Read(cd)
			edited := live + "\n[[allow.exact]]\nname = \"edited\"\n"
			tr.File(cd, edited, testfs.UID, testfs.UserGID, 0o644)
			if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
				t.Fatalf("apply 2:\n%s", out)
			}
			copies := xf1UserCopies(tr, "/home/u/.cargo", "cooldown.toml.")
			b1, b2 := copies[orig], copies[edited]
			if b1 == "" || b2 == "" {
				t.Fatalf("setup: copies %v", copies)
			}
			first := xf1Line(xr1RunUser(t, tr, "remove", "--home-only"), cd)
			if !strings.Contains(first, "refused") || !strings.Contains(first, "delete both copies") {
				t.Errorf("XF1-1: the first remove does not say how it ends: %q", first)
			}
			c.act(tr, live, edited, b1, b2)
			out := xr1RunUser(t, tr, "remove", "--home-only")
			line := xf1Line(out, cd)
			if !strings.Contains(line, c.wantWord) || !strings.Contains(line, c.wantInDetail) {
				t.Fatalf("XF1-1: remove after the person %s: %q; want %q with %q\n%s", c.name, line, c.wantWord, c.wantInDetail, out)
			}
			if got, _ := tr.Read(cd); got != c.wantFile(orig, live, edited) {
				t.Fatalf("XF1-1: %s after remove is %q", cd, got)
			}
			if tr.Exists("/home/u/.cargo/"+b1) != c.keepB1 || tr.Exists("/home/u/.cargo/"+b2) != c.keepB2 {
				t.Fatalf("XF1-1: copies after remove: %v %v; want %v %v", tr.Exists("/home/u/.cargo/"+b1), tr.Exists("/home/u/.cargo/"+b2), c.keepB1, c.keepB2)
			}
			if tr.Exists(xr1UserRec) != c.wantRecord {
				t.Fatalf("XF1-1: the user's record present %v; want %v\n%s", tr.Exists(xr1UserRec), c.wantRecord, out)
			}
		})
	}
}

// XF1-6 (b): a per-user record entry that does not say what was there
// before sch (only a hand-edited record has one) made remove delete the file.
// It is left alone now, as in root's half.
func TestXF1_6UserEntryWithoutPriorLeftAlone(t *testing.T) {
	const pip = "/home/u/.config/pip/pip.conf"
	tr := xr1UserHost(t)
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply:\n%s", out)
	}
	raw, _ := tr.Read(xr1UserRec)
	var rec map[string]any
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		t.Fatal(err)
	}
	ent, _ := rec["files"].(map[string]any)[pip].(map[string]any)
	if ent == nil || ent["prior"] == nil {
		t.Fatalf("setup: entry %v", ent)
	}
	delete(ent, "prior")
	edited, _ := json.MarshalIndent(rec, "", "  ")
	tr.File(xr1UserRec, string(edited)+"\n", testfs.UID, testfs.UserGID, 0o600)
	body, _ := tr.Read(pip)
	out := xr1RunUser(t, tr, "remove", "--home-only")
	if line := xf1Line(out, pip); !strings.Contains(line, "refused") || !strings.Contains(line, "does not say what was here before sch") {
		t.Fatalf("XF1-6: remove of an entry without prior: %q\n%s", line, out)
	}
	if got, ok := tr.Read(pip); !ok || got != body {
		t.Fatalf("XF1-6: %s after remove: present %v", pip, ok)
	}
}

// P2C3-1, user half: ~/.npmrc that sch made gets a line sch takes out and a
// token; a re-apply with another window copies it, apply 1's block
// included, and remove restored that block. It now puts the copy back
// without the block.
func TestP2C3_1UserNpmrcCopyRestoredWithoutEarlierBlock(t *testing.T) {
	const rc = "/home/u/.npmrc"
	const added = "ignore-scripts=false\n//registry.corp.invalid/:_authToken=NEW_TOK\n"
	tr := xr1UserHost(t)
	if out := xr1RunUser(t, tr, "apply", "--home-only"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply 1:\n%s", out)
	}
	cur, ok := tr.Read(rc)
	if !ok {
		t.Fatal("setup: apply 1 wrote no ~/.npmrc")
	}
	userPart, intact, err := npmrc.StripBlock([]byte(cur))
	if err != nil || !intact {
		t.Fatalf("setup: ~/.npmrc has no intact block: %v", err)
	}
	tr.File(rc, cur+added, testfs.UID, testfs.UserGID, 0o600)
	if out := xr1RunUser(t, tr, "apply", "--home-only", "--release-age-hours=72"); !strings.Contains(out, "EXIT 0") {
		t.Fatalf("apply 2:\n%s", out)
	}
	if len(xf1UserCopies(tr, "/home/u", ".npmrc.")) == 0 {
		t.Fatal("setup: apply 2 made no copy")
	}
	out := xr1RunUser(t, tr, "remove", "--home-only")
	if !strings.Contains(out, "EXIT 0") {
		t.Fatalf("remove:\n%s", out)
	}
	want := string(userPart) + added
	if got, _ := tr.Read(rc); got != want || strings.Contains(got, npmrc.BeginPrefix) {
		t.Fatalf("P2C3-1: ~/.npmrc after remove is %q; want %q\n%s", got, want, out)
	}
	if left := xf1UserCopies(tr, "/home/u", ".npmrc."); len(left) != 0 {
		t.Fatalf("P2C3-1: copies left: %v", left)
	}
}
