package render

import (
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The five config packages are pure: their code imports only packages that
// read no file, environment, clock or process (internal/root's purePkgs) and
// each other, and, type-checked (go/types):
//   - uses nothing of package time but the type time.Time and its methods
//     that read no zone: no time.Now, time.Local, time.LoadLocation, ...;
//   - calls a method of time.Time that reads the zone (time.Local, so $TZ and
//     /etc/localtime) only on a value just made UTC: t.UTC().Year();
//   - writes no output: no fmt.Print, Printf or Println (fmt.Fprint* only has
//     the writers these imports give: buffers), no builtin print or println.
var purePackages = []string{"policy", "render", "npmrc", "envfile", "selfcheck"}

var pureImports = map[string]bool{
	"bufio": true, "bytes": true, "context": true, "crypto/sha256": true, "encoding/binary": true,
	"encoding/hex": true, "encoding/json": true, "errors": true, "fmt": true, "io": true,
	"regexp": true, "slices": true, "sort": true, "strconv": true, "strings": true,
	"sync": true, "unicode/utf8": true, "time": true,
}

const modulePath = "github.com/echennells/supply-chain-hardening/internal/"

// zoneMethods are time.Time's methods that read its location, which for a
// time from time.Unix is time.Local.
var zoneMethods = map[string]bool{
	"Local": true, "Zone": true, "ZoneBounds": true, "Location": true, "In": true,
	"Year": true, "Month": true, "Day": true, "Hour": true, "Minute": true, "Second": true,
	"Nanosecond": true, "Date": true, "Clock": true, "YearDay": true, "Weekday": true,
	"ISOWeek": true, "Format": true, "String": true, "GoString": true, "AppendFormat": true,
	"MarshalText": true, "MarshalJSON": true, "AppendText": true, "MarshalBinary": true,
	"AppendBinary": true, "GobEncode": true, "IsDST": true,
}

// pureImporter type-checks the module's packages from source and the
// standard library from source.
type pureImporter struct {
	fset *token.FileSet
	std  types.Importer
	pkgs map[string]*types.Package
	t    *testing.T
}

func (im *pureImporter) Import(path string) (*types.Package, error) {
	if p, ok := im.pkgs[path]; ok {
		return p, nil
	}
	if name, ok := strings.CutPrefix(path, modulePath); ok {
		if !contains(purePackages, name) {
			// not one of the five: an empty stand-in (the import alone is
			// refused)
			p := types.NewPackage(path, filepath.Base(name))
			p.MarkComplete()
			return p, nil
		}
		files := map[string]string{}
		dir := filepath.Join("..", name)
		ents, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					return nil, err
				}
				files[e.Name()] = string(b)
			}
		}
		p, _, _ := im.check(path, files)
		im.pkgs[path] = p
		return p, nil
	}
	return im.std.Import(path)
}

func (im *pureImporter) check(path string, files map[string]string) (*types.Package, []*ast.File, *types.Info) {
	var fs []*ast.File
	for name, src := range files {
		f, err := parser.ParseFile(im.fset, path+"/"+name, src, 0)
		if err != nil {
			im.t.Fatal(err)
		}
		fs = append(fs, f)
	}
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: im}
	p, err := conf.Check(path, im.fset, fs, info)
	if err != nil {
		im.t.Fatalf("%s: %v", path, err)
	}
	return p, fs, info
}

func newPureImporter(t *testing.T) *pureImporter {
	fset := token.NewFileSet()
	return &pureImporter{fset: fset, std: importer.ForCompiler(fset, "source", nil), pkgs: map[string]*types.Package{}, t: t}
}

func checkPure(t *testing.T, im *pureImporter, path string, files map[string]string) []string {
	t.Helper()
	var bad []string
	_, fs, info := im.check(path, files)
	for _, f := range fs {
		where := func(n ast.Node) string { return im.fset.Position(n.Pos()).String() }
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			name, internal := strings.CutPrefix(p, modulePath)
			if !pureImports[p] && !(internal && contains(purePackages, name)) {
				bad = append(bad, where(imp)+": imports "+p)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.Ident:
				switch o := info.Uses[n].(type) {
				case *types.Builtin:
					if o.Name() == "print" || o.Name() == "println" {
						bad = append(bad, where(n)+": builtin "+o.Name())
					}
				case *types.Func, *types.Var, *types.Const:
					if o.Pkg() == nil || o.Parent() != o.Pkg().Scope() {
						break // a method, field or local
					}
					switch o.Pkg().Path() {
					case "time":
						bad = append(bad, where(n)+": time."+o.Name())
					case "fmt":
						if o.Name() == "Print" || o.Name() == "Printf" || o.Name() == "Println" {
							bad = append(bad, where(n)+": fmt."+o.Name())
						}
					}
				case *types.TypeName:
					if o.Pkg() != nil && o.Pkg().Path() == "time" && o.Name() != "Time" {
						bad = append(bad, where(n)+": time."+o.Name())
					}
				}
			case *ast.SelectorExpr:
				sel := info.Selections[n]
				if sel == nil || sel.Kind() == types.FieldVal {
					break
				}
				fn := sel.Obj()
				if fn.Pkg() == nil || fn.Pkg().Path() != "time" || !zoneMethods[fn.Name()] {
					break
				}
				if c, ok := ast.Unparen(n.X).(*ast.CallExpr); ok && sel.Kind() == types.MethodVal {
					if s, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr); ok && s.Sel.Name == "UTC" {
						if u := info.Selections[s]; u != nil && u.Obj().Pkg() != nil && u.Obj().Pkg().Path() == "time" {
							break // t.UTC().Year()
						}
					}
				}
				bad = append(bad, where(n)+": time.Time."+fn.Name()+" reads the zone")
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
	im := newPureImporter(t)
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
		for _, b := range checkPure(t, im, modulePath+pkg+"-check", files) {
			t.Error(b)
		}
	}
	if n < 8 {
		t.Fatalf("only %d files checked", n)
	}
	// CONTROL: each thing the check must refuse, planted alone, is found; and
	// what it must allow is not.
	const head = "package x\nimport (\n\t\"fmt\"\n\t\"strings\"\n\t\"time\"\n)\nvar _, _, _ = fmt.Sprint, strings.Builder{}, time.Time{}\n"
	for name, c := range map[string]struct {
		src  string
		want int
	}{
		"os":              {"package x\nimport \"os\"\nvar _ = os.Getenv\n", 1},
		"other-internal":  {"package x\nimport _ \"" + modulePath + "safefs\"\n", 1},
		"time.Now":        {head + "var _ = time.Now\n", 1},
		"time.Local":      {head + "func f() *time.Location { return time.Local }\n", 2},
		"renamed-time":    {"package x\nimport t2 \"time\"\nvar _ = t2.Local\n", 1},
		"Year":            {head + "func f(now time.Time) int { return now.Year() }\n", 1},
		"Local":           {head + "func f(now time.Time) int { return now.Local().Hour() }\n", 2},
		"Format":          {head + "func f(now time.Time) string { return now.Format(\"2006\") }\n", 1},
		"method-value":    {head + "func f(now time.Time) func() int { return now.Day }\n", 1},
		"String-via-fmt":  {head + "func f(now time.Time) string { return now.String() }\n", 1},
		"fmt.Println":     {head + "func f(s string) { fmt.Println(s) }\n", 1},
		"fmt.Printf":      {head + "func f(s string) { fmt.Printf(\"%s\", s) }\n", 1},
		"fmt.Print":       {head + "func f(s string) { fmt.Print(s) }\n", 1},
		"println":         {head + "func f(s string) { println(s) }\n", 1},
		"print":           {head + "func f(s string) { print(s) }\n", 1},
		"allowed-UTC":     {head + "func f(now time.Time) int { return now.UTC().Year() + now.UTC().YearDay() }\n", 0},
		"allowed-Unix":    {head + "func f(now time.Time) int64 { return now.Unix() + now.Add(0).UTC().Unix() }\n", 0},
		"allowed-Fprintf": {head + "func f(s string) string { var b strings.Builder; fmt.Fprintf(&b, \"%s\", s); return b.String() }\n", 0},
	} {
		if got := checkPure(t, im, "control/"+name, map[string]string{"x.go": c.src}); len(got) != c.want {
			t.Errorf("control %s: want %d findings, got %q", name, c.want, got)
		}
	}
}
