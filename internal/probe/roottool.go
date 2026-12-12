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
// apply or preflight --home-only (decisions 38 and 40), and returns the path
// to execute, or why not. p must pass trust.RootTool() as an executable:
// every component, each link on the way and the file itself root's and not
// writable by group or others, or owned by an id outside the user
// namespace's uid map, writable by group only for a group outside its gid
// map (decision 44); a regular file with an execute bit, not on a nosuid
// mount. A read-only mount counts for nothing. A file
// whose first line is "#!" runs its interpreter, which must pass the same
// rule, to the depth Linux follows. An interpreter named through env
// ("#!/usr/bin/env node") is found by env along the PATH the tool is given,
// so the first file of that name in envPath must pass too; envPath is that
// PATH (virtual directories), and root gives a tool only directories that
// pass the rule (RootToolDirs).
//
// Residuals (docs/v3/README.md): the dynamic loader and the libraries a
// binary loads, and the modules an interpreter loads (npm's own JavaScript
// below the file judged), are not judged; nor is code a tool's own
// configuration in HOME makes it load.
func RootToolExec(r *trust.Resolver, rootHost, p string, envPath []string) (string, error) {
	return rootToolExec(r, trust.RootTool(), rootHost, p, envPath, 0)
}

// RootToolPolicy is the policy root's tools are judged by when pol judges
// its HOME's files: trust.RootTool, for every command. Decision 44's test
// reads the namespace's id maps and asks the kernel nothing, so a read-only
// command (decision 21) uses it as apply does.
func RootToolPolicy(pol trust.Policy) trust.Policy { return trust.RootTool() }

// RootToolRefusal says why root does not run a tool, as decision 41's first
// reason asks, to a caller who is root and may be the only account (review
// AVM2-3: "run it as yourself" is no way out there). When sch knows who
// besides root can change the part of its path that failed, it names them
// (which alone lets them run code as root whenever root runs it) and what
// would settle it. When that part's owner or group reads as the overflow id
// and decision 44's test does not hold, it says what sch could not establish
// and what would settle it, and names nobody. For a refusal of another kind
// (an interpreter not found, a #! line sch does not follow), the reason.
func RootToolRefusal(err error) string {
	var te *trust.Error
	if errors.As(err, &te) {
		if te.Unconfirmed != "" {
			return fmt.Sprintf("sch could not establish that only root can change %s, so it does not run it as root (decisions 38, 44): %s", trust.Quote(te.Path), te.Unconfirmed)
		}
		if who := te.ChangedBy(); who != "" {
			return fmt.Sprintf("%s can be changed by %s, not only by root, and that alone would let them run code as root whenever root runs this tool, so sch does not run it as root (decisions 38, 44); what would settle it: that part root's and not writable by group or others (%v)", trust.Quote(te.Path), who, err)
		}
	}
	return fmt.Sprintf("as root, sch runs a tool only when every part of its path, its interpreter included, is root's and not writable by group or others, or owned outside this user namespace's id map (decisions 38, 44), and this one does not pass: %v", err)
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
