//go:build linux || darwin || windows

package root

import (
	"fmt"
	filepath "path"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/report"
)

// Remove's policy, the same in root's half and the caller's own (review
// 2d-product-1): remove restores or deletes a file only when the file is
// exactly what sch last wrote and any copy it would put back verifies.
// Anything else is refused: the file and every copy stay as they are, and the
// entry stays in the record. The refusal says what is there, where every copy
// sch made of the file is, and the one way out (decision 20): make the file
// what you want by hand, then run sch remove --forget=<path>, which drops the
// path from the record and touches no file. --forget drops only an entry
// remove refuses (P2D2-2): remove handles the file as usual, and the entry is
// dropped when that step is refused, whether its dry run foresaw the refusal
// or only the real step met it (CLN1-2: a mount point, an immutable file, a
// read-only file system). A file remove can handle is handled, as a remove
// without --forget would.

// Forgotten is the report outcome of an entry sch remove --forget dropped,
// and ForgottenDetail its detail.
const (
	Forgotten       = "forgotten"
	ForgottenDetail = "dropped from the record; the file and any copy of it were left as they are"
)

// Refusal is the detail of a file remove leaves alone: what is there (or why
// it cannot be judged), every copy sch made of dest with its path, and the
// way out. present says whether a copy of that name is still beside dest; nil
// when that cannot be asked.
//
// Every path in it is a shell word (shellWord), and what is quoted when it is
// not printable ASCII, so the detail stays printable ASCII and report.Print
// prints it as it is: the way out can be pasted into a shell as printed,
// whatever bytes the path holds (P2D2-6).
func Refusal(dest, what string, entry RecordEntry, present func(name string) bool) string {
	return (RemovalContext{Entry: entry}).Refusal(dest, what, present)
}

// RemovalContext keeps recovery advice tied to the installation being
// removed and identifies the copies named by both records for this file.
type RemovalContext struct {
	Entry, Peer RecordEntry
	HomeOnly    bool
}

func (c RemovalContext) Refusal(dest, what string, present func(string) bool) string {
	entry := c.Entry
	dir := filepath.Dir(dest)
	seen := map[string]bool{}
	var copies []string
	add := func(name, kind string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		if present != nil && !present(name) {
			kind += "; now missing"
		}
		copies = append(copies, shellWord(filepath.Join(dir, name))+" ("+kind+")")
	}
	if entry.Prior == PriorBackup && entry.Backup != "" {
		if entry.BackupHasBlock {
			add(entry.Backup, "the file as an earlier apply left it, then edited; it holds sch's block")
		} else {
			add(entry.Backup, "the file from before sch")
		}
	}
	if c := entry.OtherScope; c != nil && c.Backup != "" {
		add(c.Backup, "settings saved for the other installation")
	}
	for _, n := range entry.EditedBackups {
		add(n, "an edited copy that may still contain sch's settings")
	}
	add(c.Peer.Backup, "original copy recorded by the other installation")
	if copy := c.Peer.OtherScope; copy != nil {
		add(copy.Backup, "settings saved by the other installation")
	}
	for _, n := range c.Peer.EditedBackups {
		add(n, "edited copy recorded by the other installation")
	}
	scope := ""
	if c.HomeOnly {
		scope = " --home-only"
	}
	where := "sch made no copy of it"
	if len(copies) > 0 {
		where = "sch's copies of it: " + strings.Join(copies, ", ")
	}
	// One "left alone", whichever words the reason ended in (CLN1-6: the
	// rewrite checks end in "; left as it is").
	what = strings.TrimSuffix(strings.TrimSuffix(what, "; left alone"), "; left as it is")
	if !asciiText(what) {
		what = report.Quote(what)
	}
	d := shellWord(dest)
	sep := "; left alone. "
	if strings.Contains(what, "may be incomplete") {
		// An in-place write cut short (only the caller's half writes in
		// place, decision 5): the file was changed, not left alone.
		sep = ". "
	}
	return what + sep + where +
		". Way out: make " + d + " what you want by hand, then run sch remove --forget=" + d + scope +
		" (it drops " + d + " from sch's record and touches no file)"
}

// AwayRefusal is Refusal for a file on a drive or a share that is not there now.
// To forget the file is the way out only if that will not come back.
func (c RemovalContext) AwayRefusal(dest, drive string) string {
	body, _, _ := strings.Cut(c.Refusal(dest, "cannot be reached: "+drive+" is not there now", nil), ". Way out: ")
	scope := ""
	if c.HomeOnly {
		scope = " --home-only"
	}
	return body + ". Way out: connect it and run sch remove again. If it will not come back, run sch remove --forget=" + shellWord(dest) + scope
}

// ApplyWayOut ends the refusal of an apply for a file its record names and
// that is not as recorded: the same way out as remove's, and the option that
// goes on without the file. Without the record's entry the next apply takes
// the file as it finds it.
func ApplyWayOut(dest string, homeOnly bool) string {
	d := shellWord(dest)
	return ". Way out: make " + d + " what you want by hand (put your own file back, or delete it), then run " + forgetCommand(d, homeOnly)
}

// MissingWayOut is ApplyWayOut for a file that is gone, and KeepWayOut for one
// that can stay as it is.
func MissingWayOut(dest string, homeOnly bool) string {
	return ". Way out: put your own file back, or go on without it, and run " + forgetCommand(shellWord(dest), homeOnly)
}

func KeepWayOut(dest string, homeOnly bool) string {
	return ". Way out: leave the file as it is, and run " + forgetCommand(shellWord(dest), homeOnly)
}

func forgetCommand(word string, homeOnly bool) string {
	scope := ""
	if homeOnly {
		scope = " --home-only"
	}
	return "sch remove --forget=" + word + scope +
		" (it takes sch's other settings out too), and apply again" + SkipRest
}

// SkipRest ends the way out of a file that apply can leave alone.
const SkipRest = ". To leave this file and apply the rest: --skip-refused"

// DamagedWayOut is what to do about a record that cannot be parsed. Without
// it sch cannot tell its own settings from the person's, so nothing is
// written or removed on its word.
const DamagedWayOut = ". Way out: put a good copy of the record back, if you have one. Without one, put your own settings files back " +
	"(sch's copies of them are beside them, their names end in ~), delete the files that only sch wrote, move the record away, and apply again"

// ForgetNotNeeded is added to the detail of a --forget path remove handled
// as usual, and ForgetIfRefused to that of one a dry run says it would
// handle: --forget drops only an entry remove refuses (P2D2-2), and a dry run
// cannot know that the real step will not be refused (CLN1-2).
const (
	ForgetNotNeeded = "--forget was not needed: remove handled it as usual"
	ForgetIfRefused = "with --forget, it is dropped from the record instead only if this step is refused when it runs"
)

// ForgottenFor is the detail of an entry --forget dropped because remove
// refused it with refusal (a Refusal): ForgottenDetail, what remove found,
// and where sch's copies of the file are, by path, without the way out the
// refusal named. stillWritten says the file is still exactly what sch last
// wrote (a refusal only the real step met, the file not changed by hand
// first): it then says that sch's content stays, which no record names now
// (review 2d-polish-1, POL1-4).
func ForgottenFor(refusal string, stillWritten bool) string {
	body, _, _ := strings.Cut(refusal, ". Way out: ")
	what, where, _ := strings.Cut(body, "; left alone. ")
	d := ForgottenDetail + "; remove refused it: " + what
	if stillWritten {
		d += "; " + StillWritten
	}
	if where != "" {
		d += "; " + where
	}
	return d
}

// ForgetChangedByStep is added to the refusal of a --forget path the caller's
// half did not drop because the refused step had already changed the file
// (POL1-4; only that half writes in place).
const ForgetChangedByStep = "--forget did not drop it: the refused step had already changed the file (written in place, then refused part way), so it may no longer be what you made it"

// StillWritten is what a forgotten line adds when the file is still exactly
// what sch last wrote.
const StillWritten = "it is still exactly what sch last wrote, and no record names it now: a later apply records it as there before sch, and remove then leaves it in place"

// WithNote is detail with note after it.
func WithNote(detail, note string) string {
	if detail == "" {
		return note
	}
	return detail + "; " + note
}

// asciiText: s is printable ASCII (space to tilde), or empty.
func asciiText(s string) bool { return s == "" || report.Printable(s) }

// shellWord is s as one word that bash, zsh and other POSIX shells read
// back as exactly s, in printable ASCII (P2D2-6): bare when every byte is
// one no shell treats specially, single-quoted when s is printable ASCII,
// and otherwise in ANSI-C quotes ($'...', which bash, zsh and ksh read; dash
// and fish do not) with every byte outside printable ASCII, and ', \ and !,
// written \xHH.
func shellWord(s string) string {
	bare := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_./+-:@%,=~", c) >= 0) || c == '~' && i == 0 {
			bare = false
			break
		}
	}
	if bare {
		return s
	}
	if report.Printable(s) {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	var b strings.Builder
	b.WriteString("$'")
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '\'' || c == '\\' || c == '!' {
			fmt.Fprintf(&b, `\x%02x`, c)
		} else {
			b.WriteByte(c)
		}
	}
	b.WriteString("'")
	return b.String()
}

// What remove says is there when it refuses; WhatEdited and WhatChanged are
// the caller's half's words too.
const (
	WhatEdited  = "was edited after sch wrote it, and a later apply copied the edit and wrote sch's settings again, so which copy goes back is yours to choose"
	WhatChanged = "was changed after sch wrote it"
	whatMissing = "is missing"
	whatNoSum   = "the record holds no sha256 for it"
	whatNoPrior = "the record does not say what was here before sch"
)

// StripBackupBlock is the transform remove applies to a copy recorded with
// BackupHasBlock (P2C3-1): the copy without sch's block. A copy whose block is
// not there intact (P2D1-3b: its first line deleted; P2D1-2: edited inside),
// or that holds nothing else, is not put back.
func StripBackupBlock(data []byte) ([]byte, error) {
	out, ok, err := npmrc.StripBlock(data)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errBlockNotIntact
	}
	if len(out) == 0 {
		return nil, errNothingBesideBlock
	}
	return out, nil
}

type removeError string

func (e removeError) Error() string { return string(e) }

const (
	errBlockNotIntact     = removeError("its copy does not hold sch's block intact, so the copy cannot be put back without it")
	errNothingBesideBlock = removeError("its copy holds nothing but sch's block")
)
