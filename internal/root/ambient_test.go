//go:build linux || darwin

package root

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// M05, rule 1.4: nothing root does may depend on its environment or working
// directory. The packages root's half is built from never call a function
// that reads either (os.UserHomeDir reads $HOME, os.TempDir $TMPDIR). Checked
// on the source, so a new call fails here whatever the tests feed it.
func TestRootSideReadsNoEnvironmentOrCwd(t *testing.T) {
	banned := map[string]bool{
		"os.Getenv": true, "os.LookupEnv": true, "os.Environ": true, "os.ExpandEnv": true, "os.Expand": true,
		"os.Getwd": true, "os.Chdir": true, "os.UserHomeDir": true, "os.UserConfigDir": true, "os.UserCacheDir": true,
		"os.TempDir": true, "syscall.Getenv": true, "syscall.Environ": true, "syscall.Getwd": true,
		"unix.Getwd": true, "unix.Getenv": true,
	}
	checked := 0
	for _, dir := range []string{".", "../proc", "../safefs", "../trust", "../report"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			names := map[string]string{} // local import name -> package path base
			for _, imp := range f.Imports {
				path, _ := strconv.Unquote(imp.Path.Value)
				local := filepath.Base(path)
				if imp.Name != nil {
					local = imp.Name.Name
				}
				names[local] = filepath.Base(path)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok {
					if pkg, ok := names[id.Name]; ok && banned[pkg+"."+sel.Sel.Name] {
						t.Errorf("%s: %s.%s reads the environment or the working directory", fset.Position(sel.Pos()), pkg, sel.Sel.Name)
					}
				}
				return true
			})
			checked++
		}
	}
	if checked < 15 {
		t.Fatalf("CONTROL: only %d files checked", checked)
	}
	// CONTROL: the check finds a call when there is one.
	f, _ := parser.ParseFile(token.NewFileSet(), "x.go", "package x\nimport \"os\"\nvar _ = os.Getenv(\"X\")\n", 0)
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Getenv" {
			found = true
		}
		return true
	})
	if !found {
		t.Fatal("CONTROL: the parser saw no call")
	}
}
