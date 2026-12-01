//go:build linux || darwin

package root

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var bannedEnvCwdCalls = map[string]bool{
	"os.Getenv": true, "os.LookupEnv": true, "os.Environ": true, "os.ExpandEnv": true, "os.Expand": true,
	"os.Getwd": true, "os.Chdir": true, "os.UserHomeDir": true, "os.UserConfigDir": true, "os.UserCacheDir": true,
	"os.TempDir": true, "os.CreateTemp": true, "os.MkdirTemp": true,
	"filepath.Abs": true, "exec.LookPath": true,
	"syscall.Getenv": true, "syscall.Environ": true, "syscall.Getwd": true, "syscall.Chdir": true,
	"unix.Getwd": true, "unix.Getenv": true, "unix.Chdir": true, "unix.Fchdir": true,
}

func checkNoAmbientCalls(file string, src any) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, 0)
	if err != nil {
		return nil, err
	}
	var hits []string
	names := map[string]string{} // local import name -> package path base
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		base := filepath.Base(path)
		local := base
		if imp.Name != nil {
			if imp.Name.Name == "." {
				hits = append(hits, fmt.Sprintf("%s: dot-import of %q is forbidden in root-side packages", fset.Position(imp.Pos()), path))
				continue
			}
			local = imp.Name.Name
		}
		names[local] = base
	}
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok {
			if pkg, ok := names[id.Name]; ok && bannedEnvCwdCalls[pkg+"."+sel.Sel.Name] {
				hits = append(hits, fmt.Sprintf("%s: %s.%s reads the environment or the working directory", fset.Position(sel.Pos()), pkg, sel.Sel.Name))
			}
		}
		return true
	})
	return hits, nil
}

// M05, R3-3, rule 1.4: nothing root does may depend on its environment or
// working directory. The packages root's half is built from never call a
// function that reads either (os.UserHomeDir reads $HOME, os.TempDir/CreateTemp
// $TMPDIR, filepath.Abs cwd, exec.LookPath $PATH) and never use dot-imports.
// Checked on the source, so a new call fails here whatever the tests feed it.
func TestRootSideReadsNoEnvironmentOrCwd(t *testing.T) {
	checked := 0
	for _, dir := range []string{".", "../proc", "../safefs", "../trust", "../report", "../wrapper"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			hits, err := checkNoAmbientCalls(file, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range hits {
				t.Error(h)
			}
			checked++
		}
	}
	if checked < 16 {
		t.Fatalf("CONTROL: only %d files checked", checked)
	}
	// CONTROL: the real checker catches each banned pattern and dot-imports.
	for name, src := range map[string]string{
		"os.Getenv":     "package x\nimport \"os\"\nvar _ = os.Getenv(\"X\")\n",
		"filepath.Abs":  "package x\nimport \"path/filepath\"\nvar _, _ = filepath.Abs(\".\")\n",
		"exec.LookPath": "package x\nimport \"os/exec\"\nvar _, _ = exec.LookPath(\"sh\")\n",
		"os.CreateTemp": "package x\nimport \"os\"\nvar _, _ = os.CreateTemp(\"\", \"x\")\n",
		"dot-import":    "package x\nimport . \"os\"\nvar _ = Getenv(\"X\")\n",
	} {
		hits, err := checkNoAmbientCalls("control.go", src)
		if err != nil || len(hits) == 0 {
			t.Fatalf("CONTROL %s: checker missed it (hits=%v err=%v)", name, hits, err)
		}
	}
}
