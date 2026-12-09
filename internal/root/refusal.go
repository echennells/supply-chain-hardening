//go:build linux || darwin

package root

import (
	"path/filepath"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
)

// Remove's policy, the same in root's half and the caller's own (review
// 2d-product-1): remove restores or deletes a file only when the file is
// exactly what sch last wrote and any copy it would put back verifies.
// Anything else is refused: the file and every copy stay as they are, and the
// entry stays in the record. The refusal says what is there, where every copy
// sch made of the file is, and the one way out (decision 20): make the file
// what you want by hand, then run sch remove --forget=<path>, which drops the
// path from the record and touches no file.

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
func Refusal(dest, what string, entry RecordEntry, present func(name string) bool) string {
	dir := filepath.Dir(dest)
	var copies []string
	add := func(name, kind string) {
		if present != nil && !present(name) {
			kind += "; now missing"
		}
		copies = append(copies, filepath.Join(dir, name)+" ("+kind+")")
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
	return strings.TrimSuffix(what, "; left alone") + "; left alone. " + where +
		". Way out: make " + dest + " what you want by hand, then run sch remove --forget=" + dest +
		" (it drops " + dest + " from sch's record and touches no file)"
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
