//go:build linux || darwin || windows

package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	filepath "path"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/composer"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// ComposerCatalog maps a tested PHAR's SHA-256 digest to its release.
type ComposerCatalog map[string]string

// ComposerBuilds returns the offline compatibility table.
func ComposerBuilds() ComposerCatalog {
	return composer.Archives()
}

// Identify reads the selected executable through a trusted descriptor.
// For a system launcher, also check the root-trusted implementation.
// The boolean distinguishes an unknown build from an unsafe lookup.
func (builds ComposerCatalog) Identify(r *trust.Resolver, pol trust.Policy, path string) (composer.Build, bool) {
	const limit = 8 << 20
	archive := composerArchive(r, path)
	f, err := r.OpenFile(archive, pol)
	if err != nil {
		return composer.Build{}, false
	}
	defer f.Close()
	info := f.Info()
	if !info.IsRegular() || archive == path && !f.Executable() || info.Size <= 0 || info.Size > limit {
		return composer.Build{}, false
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(f.File(), limit+1))
	if err != nil || n != info.Size {
		return composer.Build{}, false
	}
	version, ok := builds[hex.EncodeToString(sum.Sum(nil))]
	if !ok {
		if f.Path() == composer.Launcher {
			return composer.System(r), true
		}
		return composer.Build{}, true
	}
	v, err := policy.ParseVersion(version)
	if err != nil {
		return composer.Build{}, false
	}
	return composer.Build{Version: &v}, true
}

var composerBuilds = ComposerBuilds()

// Follow the user's absolute PATH first. A launcher with unknown contents
// cannot borrow the version of a different archive later in the search.
func (s *toolSearch) composer(dirs []string) (composer.Build, bool) {
	for _, dir := range dirs {
		path := strings.TrimSuffix(dir, "/") + "/composer"
		f, err := s.projects.location(path)
		if err != nil || !f.Exec {
			continue
		}
		if !isCleanAbsPath(path) || s.projects.WorkDir == "" || s.projects.Contains(filepath.Clean(dir)) || s.projects.Contains(filepath.Dir(f.Path)) {
			s.withheld = true
			return composer.Build{}, false
		}
		v, ok := composerBuilds.Identify(s.r, s.pol, path)
		if !ok {
			s.withheld = true
			return composer.Build{}, false
		}
		return v, v.Version == nil
	}
	return composer.Build{}, false
}
