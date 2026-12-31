//go:build linux || darwin || windows

package trust_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// TestHelperResolveMatrix runs as uid 1000: args root, policy ("root"|"user"), paths...
func TestHelperResolveMatrix(t *testing.T) {
	a := testfs.ChildArgs(t)
	r, err := trust.Open(a[0])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := trust.Root()
	if a[1] == "user" {
		p = trust.User(testfs.UID)
	}
	for _, path := range a[2:] {
		got, err := r.ResolveExec(path, p)
		if err != nil {
			println("MATRIX REFUSED", path, "|", err.Error())
			continue
		}
		println("MATRIX RESOLVED", path, "->", got)
	}
}

func matrixLine(out, path string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "MATRIX ") && strings.Contains(l, " "+path+" ") {
			return l
		}
	}
	return ""
}

// ResolveExec as uid 1000 under the root policy, on Linux (O_PATH) and macOS
// (O_RDONLY, else O_EXEC), adopted from review 4's
// TestPoC4ResolveExecMatrix. The readable bad leaves (ow0757, user0755) take
// macOS's O_RDONLY branch, the one /usr/local/bin/sch takes: a judgement
// dropped there (review 4's D08) is caught on macOS CI, not only on Linux.
func TestResolveExecMatrix(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin", "/opt")
	tr.File("/usr/bin/ok0111", "X", 0, 0, 0o111)
	tr.File("/usr/bin/ok4511", "X", 0, 0, 0o4511)
	tr.File("/usr/bin/ok0100", "X", 0, 0, 0o100)
	tr.File("/usr/bin/ok0755", "X", 0, 0, 0o755)
	tr.File("/usr/bin/ow0113", "X", 0, 0, 0o113)
	tr.File("/usr/bin/gw0131", "X", 0, 0, 0o131)
	tr.File("/usr/bin/ow0757", "X", 0, 0, 0o757)                         // readable: macOS O_RDONLY branch
	tr.File("/usr/bin/gw0775", "X", 0, 0, 0o775)                         // readable: macOS O_RDONLY branch
	tr.File("/usr/bin/user0755", "X", testfs.UID, testfs.UserGID, 0o755) // readable: macOS O_RDONLY branch
	tr.File("/usr/bin/user0111", "X", testfs.UID, testfs.UserGID, 0o111)
	tr.File("/usr/bin/nobody0111", "X", testfs.Nobody, testfs.OtherGID, 0o111)
	tr.File("/usr/bin/nobody0755", "X", testfs.Nobody, testfs.OtherGID, 0o755) // readable
	tr.File("/usr/bin/none0000", "X", 0, 0, 0o000)
	tr.File("/usr/bin/none0644", "X", 0, 0, 0o644) // readable, not executable
	tr.FIFO("/usr/bin/fifo0111", 0, 0, 0o111)
	tr.Link("/usr/bin/rlink", "ok0111", 0, 0)
	tr.Link("/usr/bin/ulink", "ok0111", testfs.UID, testfs.UserGID)
	tr.Dir("/opt/udir", testfs.UID, testfs.UserGID, 0o755)
	tr.File("/opt/udir/x0111", "X", 0, 0, 0o111)
	expect := map[string]string{
		"/usr/bin/ok0111": "RESOLVED", "/usr/bin/ok4511": "RESOLVED", "/usr/bin/ok0100": "RESOLVED", "/usr/bin/ok0755": "RESOLVED",
		"/usr/bin/ow0113": "writable by others", "/usr/bin/gw0131": "writable by group",
		"/usr/bin/ow0757": "writable by others", "/usr/bin/gw0775": "writable by group", "/usr/bin/user0755": "not owned by root",
		"/usr/bin/user0111": "not owned by root", "/usr/bin/nobody0111": "not owned by root", "/usr/bin/nobody0755": "not owned by root",
		"/usr/bin/none0000": "not executable", "/usr/bin/none0644": "not executable", "/usr/bin/fifo0111": "not a regular file",
		"/usr/bin/rlink": "RESOLVED", "/usr/bin/ulink": "a link not owned by root", "/opt/udir/x0111": "not owned by root",
	}
	if runtime.GOOS == "darwin" {
		expect["/usr/bin/ok0100"] = "its ACL cannot be checked"
	}
	var paths []string
	for p := range expect {
		paths = append(paths, p)
	}
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperResolveMatrix", append([]string{tr.Root, "root"}, paths...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, p := range paths {
		if l := matrixLine(out, p); !strings.Contains(l, expect[p]) {
			t.Errorf("%s: got %q; want %q", p, l, expect[p])
		}
	}
	if l := matrixLine(out, "/usr/bin/rlink"); !strings.HasSuffix(l, "-> "+tr.Path("/usr/bin/ok0111")) {
		t.Errorf("rlink should resolve to the link target's host path: %q", l)
	}
}

// I4-f: under a user policy the platforms differ, and this pins how. Linux's
// O_PATH judges an execute-only binary the caller cannot read; macOS needs
// read permission (its fallback is for the root policy only), so it refuses.
// No caller resolves under a user policy today; both callers pass Root().
func TestResolveExecUserPolicyByPlatform(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin")
	tr.File("/usr/bin/ok0111", "X", 0, 0, 0o111)
	tr.File("/usr/bin/ok0755", "X", 0, 0, 0o755)
	tr.File("/usr/bin/user0100", "X", testfs.UID, testfs.UserGID, 0o100)
	tr.File("/usr/bin/nobody0755", "X", testfs.Nobody, testfs.OtherGID, 0o755)
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperResolveMatrix", tr.Root, "user",
		"/usr/bin/ok0111", "/usr/bin/ok0755", "/usr/bin/user0100", "/usr/bin/nobody0755")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	execOnly := "RESOLVED"
	if runtime.GOOS == "darwin" {
		execOnly = "cannot be searched or opened"
	}
	for p, w := range map[string]string{
		"/usr/bin/ok0111": execOnly, "/usr/bin/user0100": execOnly,
		"/usr/bin/ok0755": "RESOLVED", "/usr/bin/nobody0755": "owned by neither root nor uid 1000",
	} {
		if l := matrixLine(out, p); !strings.Contains(l, w) {
			t.Errorf("%s under User(1000) on %s: got %q; want %q", p, runtime.GOOS, l, w)
		}
	}
}
