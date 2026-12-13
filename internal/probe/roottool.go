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
// apply or preflight --home-only (decisions 38, 40 and 56), and returns the
// path to execute, or why not. p must pass trust.RootTool() as an
// executable: every component, each link on the way and the file itself
// root's and not writable by group or others, none on an idmapped mount; a
// regular file with an execute bit, not on a nosuid mount. A read-only mount
// counts for nothing. A file whose first line is "#!" runs its interpreter,
// which must pass the same rule, to the depth Linux follows. An interpreter
// named through env ("#!/usr/bin/env node") is found by env along the PATH
// the tool is given, so the first file of that name in envPath must pass
// too; envPath is that PATH (virtual directories), and root gives a tool
// only directories that pass the rule (RootToolDirs).
//
// Residuals (docs/v3/README.md): the dynamic loader and the libraries a
// binary loads, and the modules an interpreter loads (npm's own JavaScript
// below the file judged), are not judged; nor is code a tool's own
// configuration in HOME makes it load.
func RootToolExec(r *trust.Resolver, rootHost, p string, envPath []string) (string, error) {
	return rootToolExec(r, trust.RootTool(), rootHost, p, envPath, 0)
}

// RootToolPolicy is the policy root's tools are judged by when pol judges
// its HOME's files: trust.RootTool, for every command (decision 56).
func RootToolPolicy(pol trust.Policy) trust.Policy { return trust.RootTool() }

// RootToolRefusal says why root does not run a tool, as decision 41's first
// reason asks, to a caller who is root and may be the only account (review
// AVM2-3: "run it as yourself" is no way out there). When a part of the
// tool's path is not root's alone, it says what fstat showed (an owner
// other than root, a group or every account that may write it, a mount an
// ordinary user can make, an idmapped mount), the rule, and what would
// settle it; it names no account as able to change it beyond what fstat
// showed (on an agent VM an owner may read as an id no process there has,
// and sch does not tell those apart: decision 56). For a refusal of another
// kind (an interpreter not found, a #! line sch does not follow), the rule
// and the reason.
func RootToolRefusal(err error) string {
	var te *trust.Error
	if errors.As(err, &te) {
		if what := notRootsAlone(te); what != "" {
			return fmt.Sprintf("sch can't confirm that only root can change %s: %s; root never runs a program another account could change, since that account could then run code as root, so sch does not run it as root (decisions 38, 56); what would settle it: that path root's and not writable by group or others (%v)", trust.Quote(te.Path), what, err)
		}
	}
	return fmt.Sprintf("as root, sch runs a tool only when it, its interpreter and every directory and link on the way are root's and not writable by group or others (decisions 38, 56), and sch could not establish that for this one: %v", err)
}

// RootToolChangeable reports whether err, a refusal from RootToolExec or
// LookRootTool, is because a part of the tool's path is not root's alone
// (RootToolRefusal's first text), not for another reason.
func RootToolChangeable(err error) bool {
	var te *trust.Error
	return errors.As(err, &te) && notRootsAlone(te) != ""
}

// notRootsAlone is what fstat showed that keeps a part of a tool's path
// from being root's alone, in words; "" for a refusal of another kind.
func notRootsAlone(te *trust.Error) string {
	r := te.Reason
	switch {
	case strings.HasPrefix(r, "a link not owned by root"):
		return fmt.Sprintf("that link is owned by uid %d, not by root", te.Owner)
	case strings.HasPrefix(r, "not owned by root"):
		return fmt.Sprintf("it is owned by uid %d, not by root", te.Owner)
	case strings.HasPrefix(r, "writable by others"):
		return "every account may write it"
	case strings.HasPrefix(r, "writable by group") && te.ACL:
		return "its ACL lets other users or groups write it"
	case strings.HasPrefix(r, "writable by group"):
		return fmt.Sprintf("the members of its group, gid %d, may write it", te.Group)
	case strings.HasPrefix(r, "on a filesystem mounted nosuid"):
		return "it is on a filesystem mounted nosuid, which an ordinary user can mount with any owner on its files"
	case strings.HasPrefix(r, "on an idmapped mount"):
		return "it is on an idmapped mount, which shows that mount's view of its owner: through another mount it may belong to another account"
	}
	return ""
}

func rootToolExec(r *trust.Resolver, pol trust.Policy, rootHost, p string, envPath []string, depth int) (string, error) {
	if !isCleanAbsPath(p) {
		return "", fmt.Errorf("%s: not a clean absolute path", trust.Quote(p))
	}
	if depth > maxInterpreters {
		return "", fmt.Errorf("%s: more than %d interpreters", trust.Quote(p), maxInterpreters)
	}
	h, err := r.OpenExec(p, pol)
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
	if _, err := rootToolExec(r, pol, rootHost, interp, envPath, depth+1); err != nil {
		return "", fmt.Errorf("%s runs %s: %w", trust.Quote(p), trust.Quote(interp), err)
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
		_, err := rootToolExec(r, pol, rootHost, cand, envPath, depth+1)
		if notThere(err) {
			continue // env goes on to the next directory, as execvp does
		}
		if err != nil {
			return "", fmt.Errorf("%s runs %s from PATH: %w", trust.Quote(p), trust.Quote(cand), err)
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

// RootToolDirs keeps the directories, of dirs, that pass pol (RootTool) and
// are on no nosuid mount: the PATH root gives a tool
// it runs (decision 38), so no interpreter env finds there, and nothing the
// tool itself starts by name, comes from a directory another account may
// write or a mount a user made. Both forms are returned, as
// FilterTrustedDirs does.
func RootToolDirs(r *trust.Resolver, pol trust.Policy, dirs []string) (relDirs, hostDirs []string) {
	return filterTrustedDirs(r, pol, dirs)
}

// LookRootTool finds name for root along dirs, in order, as the shell would
// (decision 38). The first file of that name that is there decides, whether
// or not its directory passes the rule: when it passes RootToolExec under
// pol (RootTool), virt is its
// path and exe the path to run; when it does not, virt is its path, exe is
// "" and refused says why root does not run it. Nothing found: all empty.
// envPath is the PATH the tool will be given (RootToolDirs).
func LookRootTool(r *trust.Resolver, pol trust.Policy, rootHost, name string, dirs, envPath []string) (virt, exe string, refused error) {
	if r == nil || name == "" || strings.ContainsRune(name, '/') {
		return "", "", nil
	}
	for _, d := range dirs {
		if !isCleanAbsPath(d) {
			continue
		}
		cand := filepath.Join(d, name)
		if !toolThere(rootHost, cand) {
			continue
		}
		exe, err := rootToolExec(r, pol, rootHost, cand, envPath, 0)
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

// toolThere: is anything at the clean absolute path p? Only to choose which
// file is judged: the judgement is rootToolExec's own walk.
func toolThere(rootHost, p string) bool {
	if !isCleanAbsPath(p) {
		return false
	}
	_, err := os.Lstat(hostJoin(rootHost, p))
	return err == nil
}

// notThere: the path, or a link on it, names nothing (the file itself is
// not judged; its interpreter's absence is a refusal, not this).
func notThere(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
}
