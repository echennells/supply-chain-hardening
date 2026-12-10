//go:build darwin

package trust_test

// 2d-macos-acl2 (review-2d-macos-acl-1).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"golang.org/x/sys/unix"
)

// MAC1-6: the reply parser builds on Linux with its own copy of
// ATTR_CMN_EXTENDED_SECURITY; it must be the SDK's.
func TestAttrConstantIsTheSDKs(t *testing.T) {
	if trust.AttrCmnExtendedSecurity != unix.ATTR_CMN_EXTENDED_SECURITY {
		t.Fatalf("attrCmnExtendedSecurity %#x; x/sys has %#x", trust.AttrCmnExtendedSecurity, unix.ATTR_CMN_EXTENDED_SECURITY)
	}
}

// The model the dry run uses for a file or directory below directories the
// run makes (aclJudgeThrough) is what the kernel does: for each way an entry
// can be marked, a file and a directory made 0, 1 and 2 new levels down carry
// it exactly when the model says so.
func TestDarwinInheritanceModelIsTheKernels(t *testing.T) {
	b, err := os.MkdirTemp("/tmp", "sch-inh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("/bin/chmod", "-R", "-N", b).Run()
		os.RemoveAll(b)
	})
	marks := []string{
		"file_inherit", "directory_inherit", "file_inherit,directory_inherit",
		"file_inherit,directory_inherit,limit_inherit", "file_inherit,directory_inherit,only_inherit",
		"file_inherit,only_inherit", "directory_inherit,limit_inherit",
	}
	for i, mark := range marks {
		for _, kind := range []string{"file", "dir"} {
			top := filepath.Join(b, kind+string(rune('a'+i)))
			if err := os.Mkdir(top, 0o755); err != nil {
				t.Fatal(err)
			}
			right := "read" // a file inherits it: refused at 0600 (ACLReads)
			if kind == "dir" {
				right = "add_file" // a directory inherits it: refused (ACLWrites)
			}
			chmodPlusA(t, "user:daemon allow "+right+","+mark, top)
			topf, err := os.Open(top)
			if err != nil {
				t.Fatal(err)
			}
			chain := top
			for level := 0; level <= 2; level++ {
				var kernel, model trust.ACLWhy
				var at int
				if kind == "file" {
					f, err := os.OpenFile(filepath.Join(chain, "f"), os.O_CREATE|os.O_EXCL|os.O_RDONLY, 0o600)
					if err != nil {
						t.Fatal(err)
					}
					kernel, _, err = trust.FileACL(int(f.Fd()), 0o600)
					f.Close()
					if err != nil {
						t.Fatal(err)
					}
					model, at, err = trust.NewFileACLBelow(int(topf.Fd()), 0o600, level)
				} else {
					d := filepath.Join(chain, "d")
					if err := os.Mkdir(d, 0o755); err != nil {
						t.Fatal(err)
					}
					f, err := os.Open(d)
					if err != nil {
						t.Fatal(err)
					}
					kernel, _, err = trust.FileACL(int(f.Fd()), 0o777)
					f.Close()
					if err != nil {
						t.Fatal(err)
					}
					model, at, err = trust.NewDirACLBelow(int(topf.Fd()), level)
				}
				if err != nil {
					t.Fatal(err)
				}
				if kernel != model || (model != trust.ACLFine && at != 0) {
					out, _ := exec.Command("/bin/ls", "-leR", top).CombinedOutput()
					t.Errorf("%s %q, %d new levels down: kernel %v, model %v at %d\n%s", kind, mark, level, kernel, model, at, out)
				}
				next := filepath.Join(chain, "n")
				if err := os.Mkdir(next, 0o755); err != nil {
					t.Fatal(err)
				}
				chain = next
			}
			topf.Close()
		}
	}
}

// TestHelperNoOExec is TestHelperResolveMatrix on a macOS without O_EXEC.
func TestHelperNoOExec(t *testing.T) {
	a := testfs.ChildArgs(t)
	trust.SetOExecOK(false)
	r, err := trust.Open(a[0])
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, path := range a[1:] {
		if got, err := r.ResolveExec(path, trust.Root()); err != nil {
			println("MATRIX REFUSED", path, "|", err.Error())
		} else {
			println("MATRIX RESOLVED", path, "->", got)
		}
	}
}

// MAC1-3: on a macOS before 13, O_EXEC is no execute-only open, so the user
// half cannot read an execute-only binary's ACL; it refuses such a binary
// (sudo, 04511) instead of judging it without the ACL. A readable one is
// still judged (O_RDONLY). CONTROL: this macOS (15) has O_EXEC and resolves it.
func TestDarwinNoOExecRefusesExecOnly(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/usr/bin")
	tr.File("/usr/bin/ok4511", "X", 0, 0, 0o4511)
	tr.File("/usr/bin/ok0755", "X", 0, 0, 0o755)
	paths := []string{"/usr/bin/ok4511", "/usr/bin/ok0755"}
	out, err := testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperNoOExec", append([]string{tr.Root}, paths...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if l := matrixLine(out, "/usr/bin/ok4511"); !strings.Contains(l, "REFUSED") || !strings.Contains(l, "no O_EXEC") {
		t.Errorf("no O_EXEC, ok4511: %q; want refused, naming O_EXEC", l)
	}
	if l := matrixLine(out, "/usr/bin/ok0755"); !strings.Contains(l, "RESOLVED") {
		t.Errorf("no O_EXEC, ok0755 (readable): %q; want resolved", l)
	}
	out, err = testfs.RunAs(t, testfs.UID, testfs.UserGID, "TestHelperResolveMatrix", append([]string{tr.Root, "root"}, paths...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if l := matrixLine(out, "/usr/bin/ok4511"); !strings.Contains(l, "RESOLVED") {
		t.Errorf("CONTROL, O_EXEC here, ok4511: %q; want resolved", l)
	}
}
