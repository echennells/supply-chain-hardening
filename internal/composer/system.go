//go:build linux || darwin || windows

// Package composer identifies tested Linux system packages without invoking
// PHP, the launcher, a package database, or any caller-selected command.
package composer

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Each row binds a launcher to its implementation. Some different releases
// have byte-identical launchers. See tests/composer/fingerprint.py.
//
//go:embed linux.sha256
var packages string

// These exact PHARs are the inputs to tests/composer. The version is
// evidence about the selected file, not about PHP or a future install.
// Do not guess from a launcher, a filename or a neighbouring package.
//
//go:embed composer.sha256
var archives string

// Archives returns the standalone release hashes for testing a selected file.
func Archives() map[string]string {
	builds := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(archives), "\n") {
		version, sum, _ := strings.Cut(line, " ")
		builds[sum] = version
	}
	return builds
}

const Launcher = "/usr/bin/composer"

// Build describes the implementation and the interpreter the launcher names.
// The split-package digest covers Composer, not PHP or its dependencies.
type Build struct {
	Version     *policy.Version
	LegacyHome  bool
	Interpreter string
}

// System only inspects a fixed, root-trusted path. Use this for user probes
// only after selecting that launcher in the user's actual search order.
func System(r *trust.Resolver) Build {
	if runtime.GOOS != "linux" {
		return Build{}
	}
	return identify(r, packages)
}

// Reject untrusted leaf metadata before opening for reading. OpenFileAt
// repeats the trust check on the descriptor before any bytes are used.
func systemFile(r *trust.Resolver, name string) (*trust.Handle, error) {
	const dir = "/usr/bin"
	d, err := r.OpenDir(dir, trust.Root())
	if err != nil {
		return nil, err
	}
	defer d.Close()
	if d.Path() != dir {
		return nil, errors.New("unexpected system binary directory")
	}
	m, err := safefs.Stat(d, name)
	if err != nil {
		return nil, err
	}
	if m.Kind == safefs.Missing {
		return nil, unix.ENOENT
	}
	if m.Kind != safefs.Regular || trust.Root().Judge(dir+"/"+name, m.Info) != nil {
		return nil, errors.New("untrusted system Composer file")
	}
	f, err := d.OpenFileAt(name)
	if err != nil {
		return nil, err
	}
	if !m.Info.SameFile(f.Info()) || f.Path() != dir+"/"+name {
		f.Close()
		return nil, errors.New("system Composer file changed")
	}
	return f, nil
}

func identify(r *trust.Resolver, table string) Build {
	f, err := systemFile(r, "composer")
	if err != nil {
		return Build{}
	}
	unknown := Build{}
	defer f.Close()
	if !f.Executable() {
		return unknown
	}
	limit := budget{bytes: 8 << 20}
	key := limit.file(f)
	if key == nil {
		return unknown
	}
	hash := hex.EncodeToString(key)
	if release, ok := Archives()[hash]; ok {
		if v, err := policy.ParseVersion(release); err == nil {
			return Build{Version: &v}
		}
		return unknown
	}
	var layout, implementation string
	for _, line := range strings.Split(table, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 5 || fields[3] != hash {
			continue
		}
		if layout == "" {
			layout = fields[1]
			digest := payload(r, layout)
			if digest == nil {
				return unknown
			}
			implementation = hex.EncodeToString(digest)
		}
		if fields[1] != layout || fields[4] != implementation {
			continue
		}
		if v, err := policy.ParseVersion(fields[0]); err == nil {
			return Build{Version: &v, LegacyHome: layout == "legacy", Interpreter: fields[2]}
		}
	}
	return unknown
}

func payload(r *trust.Resolver, layout string) []byte {
	b := budget{entries: 1024, bytes: 12 << 20}
	var path string
	switch layout {
	case "phar":
		f, err := systemFile(r, "composer.phar")
		if err != nil {
			return nil
		}
		defer f.Close()
		return b.file(f)
	case "legacy":
		path = "/usr/share/composer/src"
	case "split":
		path = "/usr/share/php/Composer"
	default:
		return nil
	}
	d, err := r.OpenDir(path, trust.Root())
	if err != nil {
		return nil
	}
	defer d.Close()
	if d.Path() != path {
		return nil
	}
	return b.tree(d, 12)
}

type budget struct {
	bytes   int64
	entries int
}

func (b *budget) file(f *trust.Handle) []byte {
	size := f.Info().Size
	if !f.Info().IsRegular() || size < 0 || size > b.bytes {
		return nil
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f.File(), size+1)); err != nil || n != size {
		return nil
	}
	b.bytes -= size
	return h.Sum(nil)
}

// Hash sorted (name, NUL, kind, 32-byte digest) tuples. Every entry is
// significant. Reject links, partial enumerations and unexpected file types.
func (b *budget) tree(d *trust.Handle, depth int) []byte {
	if depth == 0 {
		return nil
	}
	names, err := d.File().Readdirnames(b.entries + 1)
	if err != nil && err != io.EOF || len(names) > b.entries {
		return nil
	}
	b.entries -= len(names)
	slices.Sort(names)
	h := sha256.New()
	for _, name := range names {
		entry, err := safefs.Stat(d, name)
		if err != nil || trust.Root().Judge(d.Path()+"/"+name, entry.Info) != nil {
			return nil
		}
		var child *trust.Handle
		var tag string
		switch entry.Kind {
		case safefs.Directory:
			child, err = d.OpenDirAt(name)
			tag = "\x00d"
		case safefs.Regular:
			child, err = d.OpenFileAt(name)
			tag = "\x00f"
		default:
			return nil
		}
		if err != nil {
			return nil
		}
		if child.Path() != d.Path()+"/"+name || !entry.Info.SameFile(child.Info()) {
			child.Close()
			return nil
		}
		var digest []byte
		if child.IsDir() {
			digest = b.tree(child, depth-1)
		} else {
			digest = b.file(child)
		}
		child.Close()
		if digest == nil {
			return nil
		}
		h.Write([]byte(name + tag))
		h.Write(digest)
	}
	return h.Sum(nil)
}

// HasXDG checks the directory condition used by Composer. A regular file
// at this path is not sufficient. Never infer a directory on a trust error.
func HasXDG(r *trust.Resolver) (bool, error) {
	h, err := r.OpenDir("/etc/xdg", trust.Root())
	if err == nil {
		h.Close()
		return true, nil
	}
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
		return false, nil
	}
	return false, err
}

// RootDotHome chooses the effective directory for a known system build
// without consulting a session. Do not create a directory that would
// shadow credentials in another, ambiguous location.
func (b Build) RootDotHome(r *trust.Resolver, home string) (bool, error) {
	if b.LegacyHome {
		return true, nil
	}
	xdg, err := HasXDG(r)
	if err != nil || !xdg {
		return true, err
	}
	h, err := r.OpenDir(home, trust.Root())
	if err != nil {
		return false, err
	}
	defer h.Close()
	cfg, err := plainDir(h, ".config")
	if err != nil {
		return false, err
	}
	if cfg {
		d, err := h.OpenDirAt(".config")
		if err != nil {
			return false, err
		}
		defer d.Close()
		present, err := plainDir(d, "composer")
		if err != nil || present {
			return false, err
		}
	}
	return plainDir(h, ".composer")
}

func plainDir(parent *trust.Handle, name string) (bool, error) {
	meta, err := safefs.Stat(parent, name)
	if err != nil {
		return false, err
	}
	switch meta.Kind {
	case safefs.Missing:
		return false, nil
	case safefs.Directory:
		return true, nil
	default:
		return false, errors.New("ambiguous Composer directory under root's home")
	}
}
