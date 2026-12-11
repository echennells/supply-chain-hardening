//go:build linux || darwin

package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// maxInterpreters is how many "#!" lines Linux follows for one exec
// (BINPRM_MAX_RECURSION).
const maxInterpreters = 4

// RootToolExec judges p as a tool root may run as the caller of sch verify,
// apply or preflight --home-only (decision 38), and returns the path to
// execute, or why not. p must pass trust.RootTool() as an executable: every
// component, each link on the way and the file itself root's and not
// writable by group or others, or on a read-only mount; a regular file with
// an execute bit, not on a nosuid mount. A file whose first line is "#!"
// runs its interpreter, which must pass the same rule, to the depth Linux
// follows. An interpreter named through env ("#!/usr/bin/env node") is found
// by env along the PATH the tool is given, so the first file of that name in
// envPath must pass too; envPath is that PATH (virtual directories), and
// root gives a tool only directories that pass the rule (RootToolDirs).
//
// Residuals (docs/v3/README.md): the dynamic loader and the libraries a
// binary loads, and the modules an interpreter loads (npm's own JavaScript
// below the file judged), are not judged; nor is code a tool's own
// configuration in HOME makes it load.
func RootToolExec(r *trust.Resolver, rootHost, p string, envPath []string) (string, error) {
	return rootToolExec(r, rootHost, p, envPath, 0)
}

func rootToolExec(r *trust.Resolver, rootHost, p string, envPath []string, depth int) (string, error) {
	if !isCleanAbsPath(p) {
		return "", fmt.Errorf("%s: not a clean absolute path", trust.Quote(p))
	}
	if depth > maxInterpreters {
		return "", fmt.Errorf("%s: more than %d interpreters", trust.Quote(p), maxInterpreters)
	}
	h, err := r.OpenExec(p, trust.RootTool())
	if err != nil {
		return "", err
	}
	host := h.HostPath()
	head := make([]byte, 256)
	n, rerr := h.File().ReadAt(head, 0)
	h.Close()
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return "", fmt.Errorf("%s: cannot be read: %v", trust.Quote(p), rerr)
	}
	exe := p
	if rootHost != "/" {
		exe = host // a fake root in tests: never leave it
	}
	interp, arg, isScript, err := shebang(head[:n])
	if err != nil {
		return "", fmt.Errorf("%s: %v", trust.Quote(p), err)
	}
	if !isScript {
		return exe, nil
	}
	if _, err := rootToolExec(r, rootHost, interp, envPath, depth+1); err != nil {
		return "", fmt.Errorf("%s runs %s: %v", trust.Quote(p), trust.Quote(interp), err)
	}
	if filepath.Base(interp) != "env" || arg == "" {
		return exe, nil
	}
	// env finds arg along PATH (execvp): the first file of that name runs.
	if strings.ContainsAny(arg, " \t/=") || strings.HasPrefix(arg, "-") {
		return "", fmt.Errorf("%s: its interpreter is named in a form sch does not follow (%q)", trust.Quote(p), arg)
	}
	for _, d := range envPath {
		cand := filepath.Join(d, arg)
		_, err := rootToolExec(r, rootHost, cand, envPath, depth+1)
		if notThere(err) {
			continue // env goes on to the next directory, as execvp does
		}
		if err != nil {
			return "", fmt.Errorf("%s runs %s from PATH: %v", trust.Quote(p), trust.Quote(cand), err)
		}
		return exe, nil
	}
	return "", fmt.Errorf("%s: its interpreter %s is on none of the directories root gives it", trust.Quote(p), arg)
}

// shebang reads a "#!" line as Linux does: the interpreter is the first word
// after "#!", and the rest of the line, trimmed, is one argument.
func shebang(head []byte) (interp, arg string, ok bool, err error) {
	if !bytes.HasPrefix(head, []byte("#!")) {
		return "", "", false, nil
	}
	line, _, found := bytes.Cut(head[2:], []byte("\n"))
	if !found && len(head) == 256 {
		return "", "", true, errors.New("its #! line is longer than sch reads")
	}
	s := strings.Trim(string(line), " \t\r")
	interp, arg, _ = strings.Cut(strings.ReplaceAll(s, "\t", " "), " ")
	arg = strings.TrimSpace(arg)
	if !isCleanAbsPath(interp) {
		return "", "", true, fmt.Errorf("its interpreter %q is not a clean absolute path", interp)
	}
	return interp, arg, true, nil
}

// RootToolDirs keeps the directories, of dirs, that pass trust.RootTool():
// the PATH root gives a tool it runs (decision 38), so no interpreter env
// finds there, and nothing the tool itself starts by name, comes from a
// directory another account may write. Both forms are returned, as
// FilterTrustedDirs does.
func RootToolDirs(r *trust.Resolver, dirs []string) (relDirs, hostDirs []string) {
	return filterTrustedDirs(r, trust.RootTool(), dirs)
}

// LookRootTool finds name for root along dirs, in order, as the shell would
// (decision 38). The first file of that name that is there decides, whether
// or not its directory passes the rule: when it passes RootToolExec, virt is
// its path and exe the path to run; when it does not, virt is its path, exe
// is "" and refused says why root does not run it. Nothing found: all
// empty. envPath is the PATH the tool will be given (RootToolDirs).
func LookRootTool(r *trust.Resolver, rootHost, name string, dirs, envPath []string) (virt, exe string, refused error) {
	if r == nil || name == "" || strings.ContainsRune(name, '/') {
		return "", "", nil
	}
	for _, d := range dirs {
		if !isCleanAbsPath(d) {
			continue
		}
		cand := filepath.Join(d, name)
		// Is anything there? Only to choose which file is judged: the
		// judgement is RootToolExec's own walk.
		if _, err := os.Lstat(hostJoin(rootHost, cand)); err != nil {
			continue
		}
		exe, err := RootToolExec(r, rootHost, cand, envPath)
		if notThere(err) {
			continue
		}
		if err != nil {
			return cand, "", err
		}
		return cand, exe, nil
	}
	return "", "", nil
}

// notThere: the path, or a link on it, names nothing (the file itself is
// not judged; its interpreter's absence is a refusal, not this).
func notThere(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
}
