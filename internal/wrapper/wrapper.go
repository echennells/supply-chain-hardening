// Package wrapper implements the per-account PATH entry points. It never
// renames a tool. Root uses Names for its historical allowlist only.
package wrapper

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	filepath "path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const ExitRefused = 126

// Keep the legacy names reserved, including pip. We never redirect pip to uv.
var Names = []string{"bun", "bunx", "cargo", "composer", "deno", "npm", "pip", "pip3"}

func Name(argv0 string) (string, bool) {
	name := filepath.Base(argv0)
	return name, slices.Contains(Names, name)
}

const PolicyFile = ".policy.json"

func Dir(home string) string { return filepath.Join(home, ".sch", "bin") }

type Policy struct {
	Hours    int    `json:"release_age_hours"`
	Intel    string `json:"intel"`
	Firewall string `json:"firewall,omitempty"`
	Deno     string `json:"deno,omitempty"`     // the versions that apply found, "" if not known
	Composer string `json:"composer,omitempty"` // which decide on the flags
}

func (p Policy) Marshal() string {
	b, _ := json.Marshal(p)
	return string(b) + "\n"
}

const MaxPolicyBytes = 32 << 10

func Parse(data []byte) (Policy, error) {
	var p Policy
	if len(data) > MaxPolicyBytes || json.Unmarshal(data, &p) != nil ||
		policy.CheckHours(p.Hours) != nil || p.Marshal() != string(data) {
		return Policy{}, errors.New("invalid wrapper policy")
	}
	for _, v := range []string{p.Deno, p.Composer} {
		if got, err := policy.ParseVersion(v); v != "" && (err != nil || got.String() != v) {
			return Policy{}, errors.New("invalid version in the wrapper policy")
		}
	}
	switch p.Intel {
	case "none":
		if p.Firewall != "" {
			return Policy{}, errors.New("unexpected firewall path")
		}
	case "sfw":
		if !strings.HasPrefix(p.Firewall, "/") || filepath.Clean(p.Firewall) != p.Firewall ||
			filepath.Base(p.Firewall) != "sfw" || strings.ContainsAny(p.Firewall, ":\x00") {
			return Policy{}, errors.New("invalid Socket Firewall path")
		}
	default:
		return Policy{}, errors.New("unknown wrapper intelligence provider")
	}
	return p, nil
}

// Unwrapped removes only our own directory, including repeated entries.
// Discovery must inspect the underlying tool even when a wrapper is active.
func Unwrapped(raw, home string) string {
	if home == "" {
		return raw
	}
	return strings.Join(slices.DeleteFunc(strings.Split(raw, ":"), func(d string) bool {
		return filepath.Clean(d) == Dir(home) && !slices.Contains(strings.Split(d, "/"), "..")
	}), ":")
}

// errNoTool: no program of that name on PATH.
var errNoTool = errors.New("not installed: only its wrapper is left in ~/.sch/bin")

// Target finds the program that PATH names, and keeps the visible name of a
// link (rustup and bunx need it). An error next to a path says why that program
// is not to be started: it or its folder is not safe, or an entry before it
// is one that sch does not follow. An error without a path is only about such an
// entry, and there is no program behind it.
func Target(r *trust.Resolver, pol trust.Policy, raw, name string) (string, error) {
	return lookup(r, pol, raw, name, "")
}

func lookup(r *trust.Resolver, pol trust.Policy, raw, name, active string) (string, error) {
	var odd error // the first such entry
	for _, dir := range strings.Split(raw, ":") {
		if !strings.HasPrefix(dir, "/") || slices.Contains(strings.Split(dir, "/"), "..") {
			if odd == nil {
				odd = errors.New("use only absolute PATH entries before " + name)
			}
			continue
		}
		path := filepath.Join(dir, name)
		_, ok, err := r.Look(path)
		if err != nil {
			if odd == nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
				odd = fmt.Errorf("cannot inspect %s: %w", trust.Quote(path), err)
			}
			continue
		}
		if !ok {
			continue
		}
		if odd != nil {
			return path, odd
		}
		h, err := r.OpenFile(path, pol)
		if err != nil {
			return path, err
		}
		target := h.Path()
		h.Close()
		if dir != active && strings.HasSuffix(filepath.Dir(target), "/.sch/bin") {
			return path, errors.New("another wrapper is in the tool search path")
		}
		return path, nil
	}
	return "", odd
}

// ReadPolicy loads only private, account-owned settings.
func ReadPolicy(r *trust.Resolver, pol trust.Policy, home string, uid int) (Policy, error) {
	h, err := r.OpenFile(filepath.Join(Dir(home), PolicyFile), pol)
	if err != nil {
		return Policy{}, err
	}
	defer h.Close()
	if int(h.Info().UID) != uid || h.Info().Perm() != 0600 {
		return Policy{}, errors.New("wrapper policy must be private and owned by this account")
	}
	raw, err := io.ReadAll(io.LimitReader(h.File(), MaxPolicyBytes+1))
	if err != nil {
		return Policy{}, err
	}
	return Parse(raw)
}

// Run is entered by name only. A renamed sch, root, a missing helper or
// a damaged policy must never cause an unprotected retry.
func Run(name string, args []string, self, work string, env map[string]string, stderr io.Writer) int {
	say := func(s string) { fmt.Fprintf(stderr, "sch: %s: %s\n", name, s) }
	err := launch(name, args, self, work, env, say)
	if errors.Is(err, errNoTool) {
		say(err.Error())
		return 127 // what a shell answers for a command it does not find
	}
	if err != nil {
		say("refused: " + trust.Quote(err.Error()))
	}
	return ExitRefused
}

// withoutOwn is raw without the entries that lead to our own folder, also by
// another way: a home may be reached through a link.
func withoutOwn(r *trust.Resolver, pol trust.Policy, raw, home string) string {
	own, err := r.OpenDir(Dir(home), pol)
	if err != nil {
		return raw
	}
	defer own.Close()
	return strings.Join(slices.DeleteFunc(strings.Split(raw, ":"), func(d string) bool {
		if !strings.HasSuffix(filepath.Clean(d), "/.sch/bin") {
			return false
		}
		h, err := r.OpenDir(d, pol)
		if err != nil {
			return false
		}
		defer h.Close()
		return h.Info().SameFile(own.Info())
	}), ":")
}

func launch(name string, args []string, self, work string, env map[string]string, say func(string)) error {
	uid := unix.Geteuid()
	if uid == 0 || !strings.HasPrefix(self, "/") || filepath.Base(self) != name || filepath.Base(filepath.Dir(self)) != "bin" ||
		filepath.Base(filepath.Dir(filepath.Dir(self))) != ".sch" {
		return errors.New("use the per-user wrappers installed by sch apply --wrappers as an ordinary user")
	}
	home := filepath.Dir(filepath.Dir(filepath.Dir(self)))
	r, err := trust.System()
	if err != nil {
		return err
	}
	defer r.Close()
	pol, _ := trust.PrivateGroup(r, uid, unix.Getegid())
	p, err := ReadPolicy(r, pol, home, uid)
	if err != nil {
		return err
	}
	depth, _ := strconv.Atoi(env["SCH_WRAPPER_DEPTH"])
	if depth < 0 || depth >= 12 {
		return errors.New("recursive tool invocation")
	}
	env["SCH_WRAPPER_DEPTH"] = strconv.Itoa(depth + 1)
	path := withoutOwn(r, pol, env["PATH"], home)
	tool, err := Target(r, pol, path, name)
	if err != nil {
		return err
	}
	if tool == "" {
		return errNoTool
	}
	at := place{r: r, work: work, home: home, env: env, say: say}
	if name == "deno" {
		at.npmrcDays = npmrcDays(r, pol, home)
	}
	a, intel, err := p.arguments(name, args, at)
	if err != nil {
		return err
	}
	argv := append([]string{tool}, a...)
	if intel {
		sfw, err := Target(r, pol, filepath.Dir(p.Firewall), "sfw")
		if err != nil {
			return err
		}
		if sfw == "" {
			return errors.New("Socket Firewall was requested but sfw is unavailable")
		}
		argv = append([]string{sfw}, argv...)
	}
	// Do not remove wrappers from PATH for other tools or nested commands.
	return replace(argv, env)
}

// Exec starts the caller's command with a checked wrapper directory first.
// Preserve the selected executable's visible name for symlink dispatch.
func Exec(r *trust.Resolver, pol trust.Policy, home string, env map[string]string, args []string) error {
	dir := Dir(home)
	if unix.Geteuid() == 0 || len(args) == 0 || !strings.HasPrefix(env["PATH"], dir+":") {
		return errors.New("expected an ordinary account and a verified wrapper PATH")
	}
	name, search := args[0], env["PATH"]
	if strings.Contains(name, "/") {
		if !strings.HasPrefix(name, "/") || filepath.Clean(name) != name || strings.Contains(name, ":") {
			return errors.New("use a command name or a clean absolute path")
		}
		search, name = filepath.Dir(name), filepath.Base(name)
		if _, ok, _ := r.Look(filepath.Join(dir, name)); ok && search != dir {
			return errors.New("a direct tool path skips its wrapper. Use the command name")
		}
	}
	if name == "" || name == "." || name == ".." || name == "/" {
		return errors.New("invalid command name")
	}
	bin, err := lookup(r, pol, search, name, dir)
	if err != nil {
		return err
	}
	if bin == "" {
		return errors.New("command not found: " + name)
	}
	return replace(append([]string{bin}, args[1:]...), env)
}

func replace(argv []string, env map[string]string) error {
	if unix.Geteuid() == 0 || len(argv) == 0 || !strings.HasPrefix(argv[0], "/") {
		return errors.New("wrappers require an absolute path and a non-root account")
	}
	environ := make([]string, 0, len(env))
	for k, v := range env {
		environ = append(environ, k+"="+v)
	}
	return syscall.Exec(argv[0], argv, environ)
}

// Tools is the set supported by personal installs.
var Tools = []string{"bun", "bunx", "cargo", "composer", "deno", "npm"}

func Description(name string, p Policy) string {
	switch name {
	case "bun", "bunx":
		return name + ": --no-install for runtime fetches (not for bun create)"
	case "deno":
		return "deno: minimum dependency age for resolution and --ignore-scripts for x"
	case "composer":
		return "composer: disable plugins and automatic scripts"
	case "cargo":
		if p.Intel == "sfw" {
			return "cargo: --locked where there is a Cargo.lock, and Socket Firewall"
		}
		return "cargo: --locked where there is a Cargo.lock"
	case "npm":
		if p.Intel == "sfw" {
			return "npm: Socket Firewall"
		}
		return "npm: pass-through (Socket Firewall disabled)"
	}
	return ""
}

// unfinished is what an apply that was killed leaves (safefs.CreateOrReplace).
var unfinished = regexp.MustCompile(`^\.sch-tmp-[0-9a-f]{16}$`)

// CheckDir prevents activation advice from putting unrelated executables or
// links ahead of the user's PATH. Only the dedicated private directory may
// be used. Resolve the home first so a platform alias there is harmless.
func CheckDir(r *trust.Resolver, pol trust.Policy, home string, uid int) error {
	h, err := r.OpenDir(home, pol)
	if err != nil {
		return err
	}
	defer h.Close()
	dir := Dir(home)
	d, err := r.OpenDir(dir, pol)
	if err != nil {
		return errors.New("missing or untrusted wrapper directory")
	}
	defer d.Close()
	const most = 64
	listing, err := r.Peek(dir, most)
	if err != nil || listing.Names == nil || len(listing.Names) == most || !listing.Info.SameFile(d.Info()) ||
		d.Path() != Dir(h.Path()) || d.Info().Perm() != 0700 || int(d.Info().UID) != uid {
		return errors.New("use a private, unlinked ~/.sch/bin directory owned by this account (0700)")
	}
	for _, n := range listing.Names {
		if unfinished.MatchString(n) {
			continue // no name that anybody calls
		}
		if n != PolicyFile && !slices.Contains(Tools, n) {
			return errors.New("unrelated entry in ~/.sch/bin; review the directory before adding it to PATH")
		}
		child, err := r.OpenFile(filepath.Join(dir, n), pol)
		if err != nil {
			return errors.New("cannot confirm wrapper entry")
		}
		valid := child.Path() == filepath.Join(d.Path(), n) && int(child.Info().UID) == uid
		child.Close()
		if !valid {
			return errors.New("foreign or linked wrapper entry")
		}
	}
	return nil
}
