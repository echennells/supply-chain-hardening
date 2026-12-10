//go:build linux || darwin

package root

import (
	"fmt"
	"path/filepath"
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
// remove refuses (P2D2-2).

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
	dir := filepath.Dir(dest)
	var copies []string
	add := func(name, kind string) {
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
	for _, n := range entry.EditedBackups {
		add(n, "a version edited after sch wrote the file; it holds sch's settings")
	}
	where := "sch made no copy of it"
	if len(copies) > 0 {
		where = "sch's copies of it: " + strings.Join(copies, ", ")
	}
	what = strings.TrimSuffix(what, "; left alone")
	if !asciiText(what) {
		what = report.Quote(what)
	}
	d := shellWord(dest)
	return what + "; left alone. " + where +
		". Way out: make " + d + " what you want by hand, then run sch remove --forget=" + d +
		" (it drops " + d + " from sch's record and touches no file)"
}

// ForgetNotRefused is the detail of a --forget remove does not follow
// (P2D2-2): the way out is for a file remove refuses, and remove's dry run
// (would) does not refuse dest. Dropping the entry would leave sch's content
// in place unrecorded, and a later apply would record it as there before
// sch, with the copy of the original no longer named anywhere.
func ForgetNotRefused(dest string, would report.Result) string {
	w := would.Outcome
	if would.Detail != "" {
		w += ": " + would.Detail
	}
	if !asciiText(w) {
		w = report.Quote(w)
	}
	return fmt.Sprintf("--forget is the way out of a refusal only, and remove does not refuse this file (without --forget: %s); "+
		"it was not forgotten, nothing was changed for it, and it stays in sch's record. "+
		"Run sch remove without --forget=%s to let remove handle it", w, shellWord(dest))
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
