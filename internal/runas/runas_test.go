//go:build linux || darwin

package runas

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// The test binary is its own child: TestMain answers the internal subcommand.
func TestMain(m *testing.M) {
	if code, ok := Main(os.Args, testHandlers, os.Stdin, os.Stdout, os.Stderr); ok {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

type who struct {
	UID, EUID, GID, EGID int
	Groups               []int
	Env                  []string
	Cwd                  string
	Args0                string
}

type writeReq struct{ Paths []string }
type writeResp struct{ Errs map[string]string }

var testHandlers = map[string]Handler{
	"whoami": func(_ io.Reader, out, _ io.Writer) int {
		g, _ := syscall.Getgroups()
		cwd, _ := os.Getwd()
		w := who{os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid(), g, os.Environ(), cwd, os.Args[0]}
		json.NewEncoder(out).Encode(w)
		return 0
	},
	"write": func(in io.Reader, out, _ io.Writer) int {
		var req writeReq
		json.NewDecoder(in).Decode(&req)
		resp := writeResp{Errs: map[string]string{}}
		for _, p := range req.Paths {
			// Plain create, no chown: the owner is whoever the kernel says made it.
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if err == nil {
				f.WriteString("written by the child")
				f.Close()
				resp.Errs[p] = ""
			} else {
				resp.Errs[p] = err.Error()
			}
		}
		json.NewEncoder(out).Encode(resp)
		return 0
	},
	"garbage": func(_ io.Reader, out, _ io.Writer) int { fmt.Fprint(out, "not json"); return 0 },
	"fail": func(_ io.Reader, _, errw io.Writer) int {
		fmt.Fprint(errw, "first line\nsecond line")
		return 3
	},
}

var userCred = Cred{UID: testfs.UID, GID: testfs.UserGID, Groups: []uint32{testfs.UserGID, testfs.OtherGID}, Name: "u", Home: "/nonexistent"}

func TestRunAsCredentialsAndCleanEnv(t *testing.T) {
	testfs.RequireRoot(t)
	t.Setenv("SCH_PARENT_SECRET", "must-not-reach-the-child")
	t.Setenv("GODEBUG", "x=1")
	var w who
	if err := Run(context.Background(), userCred, "whoami", struct{}{}, &w); err != nil {
		t.Fatal(err)
	}
	if w.UID != testfs.UID || w.EUID != testfs.UID || w.GID != testfs.UserGID || w.EGID != testfs.UserGID {
		t.Fatalf("child ids %+v", w)
	}
	slices.Sort(w.Groups)
	if !slices.Equal(w.Groups, []int{testfs.UserGID, testfs.OtherGID}) {
		t.Fatalf("child groups %v; want exactly [1000 65534] (root's dropped)", w.Groups)
	}
	if !slices.Equal(w.Env, userCred.Env()) {
		t.Fatalf("child env %q; want exactly %q", w.Env, userCred.Env())
	}
	if w.Cwd != "/" || w.Args0 != "sch" {
		t.Fatalf("child cwd %q argv0 %q", w.Cwd, w.Args0)
	}
	// CONTROL: the parent really is root with root's groups, so the above is the switch.
	if os.Geteuid() != 0 {
		t.Fatal("parent not root")
	}
	// No supplementary groups at all: setgroups(0), not root's inherited list.
	c := userCred
	c.Groups = nil
	if err := Run(context.Background(), c, "whoami", struct{}{}, &w); err != nil {
		t.Fatal(err)
	}
	if len(w.Groups) != 0 && !(len(w.Groups) == 1 && w.Groups[0] == testfs.UserGID) {
		t.Fatalf("child groups %v; want none", w.Groups)
	}
}

func TestRunAsWritesAsTheUser(t *testing.T) {
	tr := testfs.New(t)
	tr.Dir("/w", testfs.UID, testfs.UserGID, 0o755)
	tr.Dirs("/r")
	var resp writeResp
	req := writeReq{Paths: []string{tr.Path("/w/f"), tr.Path("/r/f")}}
	if err := Run(context.Background(), userCred, "write", req, &resp); err != nil {
		t.Fatal(err)
	}
	if e := resp.Errs[tr.Path("/w/f")]; e != "" {
		t.Fatalf("write in the user's dir: %s", e)
	}
	st, ok := tr.Stat("/w/f")
	if !ok {
		t.Fatal("/w/f missing")
	}
	if st.Uid != testfs.UID || st.Gid != testfs.UserGID {
		t.Fatalf("file owner %d:%d; want the user's 1000:1000", st.Uid, st.Gid)
	}
	// Root could write /r; the child cannot: it is not root.
	if e := resp.Errs[tr.Path("/r/f")]; !strings.Contains(e, "permission denied") {
		t.Fatalf("write in root's dir: %q; want permission denied", e)
	}
	if tr.Exists("/r/f") {
		t.Fatal("the child wrote in a root-owned directory")
	}
}

func TestRunAsRefusesRoot(t *testing.T) {
	var w who
	for _, c := range []Cred{{UID: 0, GID: 0}, {UID: 0, GID: 1000}, {UID: 1000, GID: 0}} {
		if err := Run(context.Background(), c, "whoami", struct{}{}, &w); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}

func TestRunAsBadChild(t *testing.T) {
	testfs.RequireRoot(t)
	var w who
	err := Run(context.Background(), userCred, "garbage", struct{}{}, &w)
	if err == nil || !strings.Contains(err.Error(), "unreadable answer") {
		t.Fatalf("garbage: %v", err)
	}
	err = Run(context.Background(), userCred, "fail", struct{}{}, &w)
	if err == nil || !strings.Contains(err.Error(), `exit status 3: "first line"`) || strings.Contains(err.Error(), "second") {
		t.Fatalf("fail: %v", err)
	}
}

func TestMainDispatch(t *testing.T) {
	var out, errb bytes.Buffer
	if _, ok := Main([]string{"sch", "version"}, testHandlers, nil, &out, &errb); ok {
		t.Fatal("dispatched a normal command")
	}
	if _, ok := Main([]string{"sch"}, testHandlers, nil, &out, &errb); ok {
		t.Fatal("dispatched no command")
	}
	if code, ok := Main([]string{"sch", Subcommand}, testHandlers, nil, &out, &errb); !ok || code != 2 {
		t.Fatalf("bad arity: %d %v", code, ok)
	}
	if code, ok := Main([]string{"sch", Subcommand, "nope"}, testHandlers, nil, &out, &errb); !ok || code != 2 {
		t.Fatalf("unknown handler: %d %v", code, ok)
	}
}

func TestLookup(t *testing.T) {
	c, err := Lookup(os.Getuid())
	if err != nil {
		t.Skipf("no account database entry for this uid: %v", err)
	}
	if c.UID != uint32(os.Getuid()) || c.Home == "" || c.Name == "" {
		t.Fatalf("%+v", c)
	}
	if _, err := Lookup(1 << 30); err == nil {
		t.Fatal("found an account for uid 2^30")
	}
}

func TestCapped(t *testing.T) {
	w := &capped{max: 4}
	w.Write([]byte("ab"))
	w.Write([]byte("cdef"))
	if w.String() != "abcd" || !w.over {
		t.Fatalf("%q %v", w.String(), w.over)
	}
}
