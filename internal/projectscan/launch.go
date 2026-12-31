//go:build linux || darwin || windows

package projectscan

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"maps"
	"os"
)

// Only the opt-in gate keeps a record of selected checkout files. Key it by
// a digest of the exact path to bound memory even for deeply nested trees.
// Compare the bytes actually scanned, including just the prefix of binaries.
type launchFile struct {
	info fs.FileInfo
	sum  [32]byte
}

type launchView struct {
	files     map[[32]byte]launchFile
	initFiles map[string]bool
	checking  bool
}

func (v *launchView) observe(name string, info fs.FileInfo, data []byte) bool {
	key := sha256.Sum256([]byte(name))
	prev, found := v.files[key]
	if !v.checking {
		v.files[key] = launchFile{info, sha256.Sum256(data)}
		return !found
	}
	if !found || !os.SameFile(prev.info, info) || prev.info.Size() != info.Size() ||
		prev.info.Mode() != info.Mode() || prev.sum != sha256.Sum256(data) {
		return false
	}
	delete(v.files, key)
	return true
}

// InspectForLaunch returns a one-use check to run after tool resolution.
// Reuse the bounded descriptor walk so added files, dropped coverage and
// links are handled just like the scan. A worktree can still change later.
func InspectForLaunch(extended bool) (Report, func() bool) {
	opt := Options{Extended: extended}
	v := &launchView{files: make(map[[32]byte]launchFile)}
	report := inspect(context.Background(), ".", opt, v)
	return report, func() bool {
		if !report.Complete || v.checking {
			return false
		}
		original := v.initFiles
		v.checking = true
		again := inspect(context.Background(), ".", opt, v)
		return again.Complete && len(v.files) == 0 && maps.Equal(original, v.initFiles)
	}
}
