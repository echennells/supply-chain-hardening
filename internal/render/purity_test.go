package render

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The five config packages are pure: their code imports only packages that
// read no file, environment, clock or process (internal/root's purePkgs), each
// other, and "time" for the time.Time type alone (no time.Now, no zone).
var purePackages = []string{"policy", "render", "npmrc", "envfile", "selfcheck"}

var pureImports = map[string]bool{
	"bufio": true, "bytes": true, "context": true, "crypto/sha256": true, "encoding/binary": true,
	"encoding/hex": true, "encoding/json": true, "errors": true, "fmt": true, "io": true,
	"regexp": true, "slices": true, "sort": true, "strconv": true, "strings": true,
	"sync": true, "unicode/utf8": true,
}

func checkPure(t *testing.T, dir string, files map[string]string) []string {
	t.Helper()
	var bad []string
	for name, src := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		timeName := ""
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			switch {
			case pureImports[p]:
			case p == "time":
				timeName = "time"
				if imp.Name != nil {
					timeName = imp.Name.Name
				}
			case strings.HasPrefix(p, "github.com/echennells/supply-chain-hardening/internal/"):
				if !contains(purePackages, strings.TrimPrefix(p, "github.com/echennells/supply-chain-hardening/internal/")) {
					bad = append(bad, dir+"/"+name+": imports "+p)
				}
			default:
				bad = append(bad, dir+"/"+name+": imports "+p)
			}
		}
		if timeName == "" {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == timeName && sel.Sel.Name != "Time" {
					bad = append(bad, dir+"/"+name+": uses time."+sel.Sel.Name)
				}
			}
			return true
		})
	}
	return bad
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestConfigPackagesArePure(t *testing.T) {
	n := 0
	for _, pkg := range purePackages {
		dir := filepath.Join("..", pkg)
		ents, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]string{}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			files[e.Name()] = string(b)
			n++
		}
		for _, b := range checkPure(t, pkg, files) {
			t.Error(b)
		}
	}
	if n < 8 {
		t.Fatalf("only %d files checked", n)
	}
	// CONTROL: the check sees what it must refuse.
	bad := checkPure(t, "control", map[string]string{
		"a.go": "package x\nimport \"os\"\nvar _ = os.Getenv\n",
		"b.go": "package x\nimport \"time\"\nvar _ = time.Now\n",
		"c.go": "package x\nimport t2 \"time\"\nvar _ = t2.Local\n",
		"d.go": "package x\nimport \"github.com/echennells/supply-chain-hardening/internal/safefs\"\nvar _ = safefs.X\n",
	})
	if len(bad) != 4 {
		t.Fatalf("control: %v", bad)
	}
}
