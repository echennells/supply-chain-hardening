//go:build linux || darwin

// Package runas runs user-side work as that user (engineering rules 1.3, 1.4):
// root re-executes this same binary with SysProcAttr.Credential, so the kernel
// switches uid, gid and groups in the child before exec. Nothing calls setuid
// inside the Go runtime.
//
// The child gets a hidden internal subcommand, a clean fixed environment, "/"
// as its directory, its request as JSON on stdin, and answers with JSON on
// stdout. It acts with the user's privileges only; root reads its answer for
// the report and decides nothing from it.
package runas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Subcommand is argv[1] of a re-executed child. Hidden: not in sch's usage.
const Subcommand = "__sch-internal-runas"

// maxResponse caps what a child may answer; maxStderr what is kept of its stderr.
const (
	maxResponse = 4 << 20
	maxStderr   = 64 << 10
)

// Timeout bounds one child.
var Timeout = 5 * time.Minute

// Cred is the account a child runs as.
type Cred struct {
	UID, GID uint32
	Groups   []uint32 // supplementary groups; root's are always dropped
	Name     string
	Home     string
}

// Lookup reads uid's account from the system database: name, home, primary
// group and supplementary groups. HOME and the rest of the caller's
// environment play no part.
func Lookup(uid int) (Cred, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return Cred{}, fmt.Errorf("no account for uid %d: %v", uid, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return Cred{}, fmt.Errorf("uid %d: primary group %q is not numeric", uid, u.Gid)
	}
	c := Cred{UID: uint32(uid), GID: uint32(gid), Name: u.Username, Home: u.HomeDir}
	ids, err := u.GroupIds()
	if err != nil {
		return Cred{}, fmt.Errorf("uid %d: its groups cannot be read: %v", uid, err)
	}
	for _, s := range ids {
		g, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return Cred{}, fmt.Errorf("uid %d: group %q is not numeric", uid, s)
		}
		c.Groups = append(c.Groups, uint32(g))
	}
	return c, nil
}

// Env is the child's whole environment.
func (c Cred) Env() []string {
	return []string{
		"HOME=" + c.Home,
		"USER=" + c.Name,
		"LOGNAME=" + c.Name,
		"PATH=/usr/bin:/bin",
		"LC_ALL=C",
	}
}

// Handler is one internal subcommand, run in the child.
type Handler func(stdin io.Reader, stdout, stderr io.Writer) int

// Main is the child side. When args name the internal subcommand it runs the
// handler and returns its exit status and true; otherwise it returns false.
func Main(args []string, handlers map[string]Handler, stdin io.Reader, stdout, stderr io.Writer) (int, bool) {
	if len(args) < 2 || args[1] != Subcommand {
		return 0, false
	}
	if len(args) != 3 {
		fmt.Fprintln(stderr, "sch: internal: bad call")
		return 2, true
	}
	h, ok := handlers[args[2]]
	if !ok {
		fmt.Fprintln(stderr, "sch: internal: no such handler")
		return 2, true
	}
	return h(stdin, stdout, stderr), true
}

// Run re-executes this binary as c, runs handler there with req as JSON on its
// stdin, and decodes its JSON answer into resp.
func Run(ctx context.Context, c Cred, handler string, req, resp any) error {
	if c.UID == 0 || c.GID == 0 {
		return errors.New("runas: refusing to run user-side work as root or with group 0")
	}
	exe, err := selfExe()
	if err != nil {
		return fmt.Errorf("runas: this binary cannot be found again: %v", err)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("runas: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Args = []string{"sch", Subcommand, handler} // argv[0] "sch": never a wrapper name
	cmd.Env = c.Env()
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(body)
	out := &capped{max: maxResponse}
	errb := &capped{max: maxStderr}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.SysProcAttr = sysProcAttr(c)
	// Linux's Pdeathsig follows the thread that started the child: keep that
	// thread until the child is gone.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("runas uid %d: %v%s", c.UID, err, firstLine(errb.Bytes()))
	}
	if out.over {
		return fmt.Errorf("runas uid %d: answer larger than %d bytes", c.UID, maxResponse)
	}
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(resp); err != nil {
		return fmt.Errorf("runas uid %d: unreadable answer: %v", c.UID, err)
	}
	return nil
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return ""
	}
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return ": " + strconv.Quote(s)
}

// capped keeps the first max bytes written to it and notes any excess.
type capped struct {
	bytes.Buffer
	max  int
	over bool
}

func (w *capped) Write(p []byte) (int, error) {
	if room := w.max - w.Len(); room < len(p) {
		w.over = true
		if room > 0 {
			w.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return w.Buffer.Write(p)
}
