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
//   - uses nothing of package time but the type time.Time and its allowlisted
//     zone-independent methods: no time.Now, time.Local, time.LoadLocation, ...;
//   - calls any other method of time.Time (reading time.Local, so $TZ and
//     /etc/localtime) only on a value just made UTC: t.UTC().Year(), and never
//     Local/In/Unmarshal*/GobDecode;
//   - never passes a time.Time (or composite containing one) outside time and
//     the five pure packages, nor converts/assigns one to an interface, without
//     .UTC() (catches fmt.Sprint(now), fmt.Errorf("%v", now), fmt.Stringer,
//     json.Marshal(now));
//   - uses only allowlisted fmt (no Print*, no Scan*) and context (no
//     WithTimeout*, no WithDeadline*) symbols, and no builtin print/println.
var purePackages = []string{"policy", "render", "npmrc", "envfile", "selfcheck"}

var pureImports = map[string]bool{
	"bufio": true, "bytes": true, "context": true, "crypto/sha256": true, "encoding/binary": true,
	"encoding/hex": true, "encoding/json": true, "errors": true, "fmt": true, "io": true,
	"regexp": true, "slices": true, "sort": true, "strconv": true, "strings": true,
	"sync": true, "unicode/utf8": true, "time": true,
}

const modulePath = "github.com/echennells/supply-chain-hardening/internal/"

// pureTimeMethods are time.Time's methods that depend only on the instant
// (never on its Location / time.Local). Every other time.Time method is
// refused unless called directly on X.UTC(), and alwaysForbiddenTimeMethods
// are refused unconditionally.
var pureTimeMethods = map[string]bool{
	"UTC": true, "Unix": true, "UnixMilli": true, "UnixMicro": true, "UnixNano": true,
	"Add": true, "Sub": true, "Before": true, "After": true, "Equal": true,
	"Compare": true, "IsZero": true,
}

var alwaysForbiddenTimeMethods = map[string]bool{
	"Local": true, "In": true,
	"UnmarshalText": true, "UnmarshalJSON": true, "UnmarshalBinary": true, "GobDecode": true,
}

// pureFmt are the fmt package-level symbols that touch neither stdout nor stdin.
var pureFmt = map[string]bool{
	"Sprint": true, "Sprintf": true, "Sprintln": true,
	"Fprint": true, "Fprintf": true, "Fprintln": true,
	"Append": true, "Appendf": true, "Appendln": true,
	"Errorf":   true,
	"Stringer": true, "GoStringer": true, "Formatter": true, "State": true,
}

// pureContext are the context package-level symbols that do not read the clock.
var pureContext = map[string]bool{
	"Background": true, "TODO": true,
	"WithCancel": true, "WithCancelCause": true, "WithValue": true, "WithoutCancel": true,
	"AfterFunc": true, "Cause": true,
	"Context": true, "CancelFunc": true, "CancelCauseFunc": true,
	"Canceled": true, "DeadlineExceeded": true,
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
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
		Instances:  map[*ast.Ident]types.Instance{},
	}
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

func isUTCCall(e ast.Expr, info *types.Info) bool {
	c, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return false
	}
	s, ok := ast.Unparen(c.Fun).(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "UTC" {
		return false
	}
	u := info.Selections[s]
	return u != nil && u.Kind() == types.MethodVal && u.Obj().Pkg() != nil && u.Obj().Pkg().Path() == "time"
}

func containsTime(t types.Type, seen map[types.Type]bool) bool {
	if t == nil {
		return false
	}
	if seen[t] {
		return false
	}
	seen[t] = true
	switch u := t.(type) {
	case *types.Named:
		if obj := u.Obj(); obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "time" && (obj.Name() == "Time" || obj.Name() == "Location") {
			return true
		}
		return containsTime(u.Underlying(), seen)
	case *types.Alias:
		return containsTime(types.Unalias(u), seen)
	case *types.Pointer:
		return containsTime(u.Elem(), seen)
	case *types.Slice:
		return containsTime(u.Elem(), seen)
	case *types.Array:
		return containsTime(u.Elem(), seen)
	case *types.Map:
		return containsTime(u.Key(), seen) || containsTime(u.Elem(), seen)
	case *types.Chan:
		return containsTime(u.Elem(), seen)
	case *types.Tuple:
		for i := 0; i < u.Len(); i++ {
			if containsTime(u.At(i).Type(), seen) {
				return true
			}
		}
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if containsTime(u.Field(i).Type(), seen) {
				return true
			}
		}
	}
	return false
}

func isInterfaceType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Interface)
	return ok
}

func isPureCalleePkg(pkg, self *types.Package) bool {
	if pkg == nil {
		return false
	}
	if pkg == self || pkg.Path() == "time" {
		return true
	}
	name, internal := strings.CutPrefix(pkg.Path(), modulePath)
	return internal && contains(purePackages, name)
}

func checkPure(t *testing.T, im *pureImporter, path string, files map[string]string) []string {
	t.Helper()
	var bad []string
	selfPkg, fs, info := im.check(path, files)
	for _, f := range fs {
		where := func(n ast.Node) string { return im.fset.Position(n.Pos()).String() }
		checkTimeEscape := func(e ast.Expr, why string) {
			if e == nil || isUTCCall(e, info) {
				return
			}
			if typ := info.TypeOf(e); containsTime(typ, map[types.Type]bool{}) {
				bad = append(bad, where(e)+": "+why)
			}
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			name, internal := strings.CutPrefix(p, modulePath)
			if !pureImports[p] && !(internal && contains(purePackages, name)) {
				bad = append(bad, where(imp)+": imports "+p)
			}
		}
		// Refuse instantiating any generic function or type with a type argument
		// containing time.Time (S3C1R3-2: closes implicit generics, generic
		// structs, and constrained Stringer generics).
		for id, inst := range info.Instances {
			if im.fset.File(id.Pos()) != im.fset.File(f.Pos()) {
				continue
			}
			for i := 0; i < inst.TypeArgs.Len(); i++ {
				if containsTime(inst.TypeArgs.At(i), map[types.Type]bool{}) {
					bad = append(bad, where(id)+": generic instantiated with time.Time")
					break
				}
			}
		}
		var retStack []*types.Tuple
		var walk func(ast.Node)
		walk = func(n ast.Node) {
			if n == nil {
				return
			}
			// Track enclosing function result types for ReturnStmt checks.
			switch fn := n.(type) {
			case *ast.FuncDecl:
				if obj := info.Defs[fn.Name]; obj != nil {
					if sig, ok := obj.Type().(*types.Signature); ok {
						retStack = append(retStack, sig.Results())
						defer func() { retStack = retStack[:len(retStack)-1] }()
					}
				}
			case *ast.FuncLit:
				if sig, ok := info.TypeOf(fn).(*types.Signature); ok {
					retStack = append(retStack, sig.Results())
					defer func() { retStack = retStack[:len(retStack)-1] }()
				}
			}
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
						if !pureFmt[o.Name()] {
							bad = append(bad, where(n)+": fmt."+o.Name())
						}
					case "context":
						if !pureContext[o.Name()] {
							bad = append(bad, where(n)+": context."+o.Name())
						}
					}
				case *types.TypeName:
					if o.Pkg() == nil {
						break
					}
					switch o.Pkg().Path() {
					case "time":
						if o.Name() != "Time" {
							bad = append(bad, where(n)+": time."+o.Name())
						}
					case "fmt":
						if !pureFmt[o.Name()] {
							bad = append(bad, where(n)+": fmt."+o.Name())
						}
					case "context":
						if !pureContext[o.Name()] {
							bad = append(bad, where(n)+": context."+o.Name())
						}
					}
				}
			case *ast.SelectorExpr:
				sel := info.Selections[n]
				if sel == nil || sel.Kind() == types.FieldVal {
					break
				}
				fn := sel.Obj()
				if fn.Pkg() == nil || fn.Pkg().Path() != "time" || pureTimeMethods[fn.Name()] {
					break
				}
				if !alwaysForbiddenTimeMethods[fn.Name()] && sel.Kind() == types.MethodVal && isUTCCall(n.X, info) {
					break // t.UTC().Year()
				}
				bad = append(bad, where(n)+": time.Time."+fn.Name()+" reads or mutates the zone")
			case *ast.CallExpr:
				if tv, ok := info.Types[n.Fun]; ok && tv.IsType() {
					// Explicit conversion, e.g. any(now) or fmt.Stringer(now).
					if isInterfaceType(tv.Type) && len(n.Args) == 1 {
						checkTimeEscape(n.Args[0], "time.Time converted to interface without .UTC()")
					}
					break
				}
				// Determine whether callee belongs to time or one of our pure packages.
				var calleePkg *types.Package
				switch fun := ast.Unparen(n.Fun).(type) {
				case *ast.Ident:
					if obj := info.Uses[fun]; obj != nil {
						calleePkg = obj.Pkg()
					}
				case *ast.SelectorExpr:
					if sel := info.Selections[fun]; sel != nil {
						calleePkg = sel.Obj().Pkg()
					} else if obj := info.Uses[fun.Sel]; obj != nil {
						calleePkg = obj.Pkg()
					}
				}
				external := !isPureCalleePkg(calleePkg, selfPkg)
				var sig *types.Signature
				if ft := info.TypeOf(n.Fun); ft != nil {
					sig, _ = ft.Underlying().(*types.Signature)
				}
				for i, arg := range n.Args {
					paramIface := false
					if sig != nil && sig.Params().Len() > 0 {
						if len(n.Args) == 1 && sig.Params().Len() > 1 {
							if tup, ok := info.TypeOf(arg).(*types.Tuple); ok {
								for j := 0; j < tup.Len(); j++ {
									pIdx := j
									var pt types.Type
									if sig.Variadic() && pIdx >= sig.Params().Len()-1 {
										if sl, ok := sig.Params().At(sig.Params().Len() - 1).Type().(*types.Slice); ok {
											pt = sl.Elem()
										}
									} else if pIdx < sig.Params().Len() {
										pt = sig.Params().At(pIdx).Type()
									}
									if (external || isInterfaceType(pt)) && containsTime(tup.At(j).Type(), map[types.Type]bool{}) {
										bad = append(bad, where(arg)+": time.Time passed via tuple outside pure packages or as interface without .UTC()")
										break
									}
								}
								continue
							}
						}
						pIdx := i
						if sig.Variadic() && pIdx >= sig.Params().Len()-1 {
							pIdx = sig.Params().Len() - 1
							if sl, ok := sig.Params().At(pIdx).Type().(*types.Slice); ok {
								paramIface = isInterfaceType(sl.Elem())
							}
						} else if pIdx < sig.Params().Len() {
							paramIface = isInterfaceType(sig.Params().At(pIdx).Type())
						}
					}
					if external || paramIface {
						checkTimeEscape(arg, "time.Time passed outside pure packages or as interface without .UTC()")
					}
				}
			case *ast.ValueSpec:
				if n.Type != nil && isInterfaceType(info.TypeOf(n.Type)) {
					for _, v := range n.Values {
						checkTimeEscape(v, "time.Time assigned to interface without .UTC()")
					}
				}
			case *ast.AssignStmt:
				if len(n.Lhs) == len(n.Rhs) {
					for i, lhs := range n.Lhs {
						if isInterfaceType(info.TypeOf(lhs)) {
							checkTimeEscape(n.Rhs[i], "time.Time assigned to interface without .UTC()")
						}
					}
				} else if len(n.Rhs) == 1 {
					if tup, ok := info.TypeOf(n.Rhs[0]).(*types.Tuple); ok && tup.Len() == len(n.Lhs) {
						for i, lhs := range n.Lhs {
							if isInterfaceType(info.TypeOf(lhs)) && containsTime(tup.At(i).Type(), map[types.Type]bool{}) {
								bad = append(bad, where(n.Rhs[0])+": time.Time unpacked into interface without .UTC()")
							}
						}
					}
				}
			case *ast.RangeStmt:
				if xt := info.TypeOf(n.X); xt != nil {
					var kt, vt types.Type
					u := xt.Underlying()
					if p, ok := u.(*types.Pointer); ok {
						u = p.Elem().Underlying()
					}
					switch u := u.(type) {
					case *types.Slice:
						vt = u.Elem()
					case *types.Array:
						vt = u.Elem()
					case *types.Map:
						kt, vt = u.Key(), u.Elem()
					case *types.Chan:
						kt = u.Elem()
					case *types.Signature:
						if u.Params().Len() == 1 {
							if yield, ok := u.Params().At(0).Type().Underlying().(*types.Signature); ok {
								if yield.Params().Len() >= 1 {
									kt = yield.Params().At(0).Type()
								}
								if yield.Params().Len() >= 2 {
									vt = yield.Params().At(1).Type()
								}
							}
						}
					}
					if n.Key != nil && isInterfaceType(info.TypeOf(n.Key)) && containsTime(kt, map[types.Type]bool{}) {
						bad = append(bad, where(n.Key)+": time.Time ranged into interface without .UTC()")
					}
					if n.Value != nil && isInterfaceType(info.TypeOf(n.Value)) && containsTime(vt, map[types.Type]bool{}) {
						bad = append(bad, where(n.Value)+": time.Time ranged into interface without .UTC()")
					}
				}
			case *ast.ReturnStmt:
				if len(retStack) > 0 {
					res := retStack[len(retStack)-1]
					if res != nil && len(n.Results) == res.Len() {
						for i, r := range n.Results {
							if isInterfaceType(res.At(i).Type()) {
								checkTimeEscape(r, "time.Time returned as interface without .UTC()")
							}
						}
					} else if res != nil && len(n.Results) == 1 && res.Len() > 1 {
						if tup, ok := info.TypeOf(n.Results[0]).(*types.Tuple); ok && tup.Len() == res.Len() {
							for i := 0; i < tup.Len(); i++ {
								if isInterfaceType(res.At(i).Type()) && containsTime(tup.At(i).Type(), map[types.Type]bool{}) {
									bad = append(bad, where(n.Results[0])+": time.Time returned via tuple as interface without .UTC()")
								}
							}
						}
					}
				}
			case *ast.CompositeLit:
				litType := info.TypeOf(n)
				if litType == nil {
					break
				}
				u := litType.Underlying()
				if p, ok := u.(*types.Pointer); ok {
					u = p.Elem().Underlying()
				}
				switch u := u.(type) {
				case *types.Slice:
					if isInterfaceType(u.Elem()) {
						for _, elt := range n.Elts {
							if kv, ok := elt.(*ast.KeyValueExpr); ok {
								checkTimeEscape(kv.Value, "time.Time placed in interface slice without .UTC()")
							} else {
								checkTimeEscape(elt, "time.Time placed in interface slice without .UTC()")
							}
						}
					}
				case *types.Array:
					if isInterfaceType(u.Elem()) {
						for _, elt := range n.Elts {
							if kv, ok := elt.(*ast.KeyValueExpr); ok {
								checkTimeEscape(kv.Value, "time.Time placed in interface array without .UTC()")
							} else {
								checkTimeEscape(elt, "time.Time placed in interface array without .UTC()")
							}
						}
					}
				case *types.Map:
					for _, elt := range n.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							if isInterfaceType(u.Key()) {
								checkTimeEscape(kv.Key, "time.Time used as interface map key without .UTC()")
							}
							if isInterfaceType(u.Elem()) {
								checkTimeEscape(kv.Value, "time.Time placed in interface map without .UTC()")
							}
						}
					}
				case *types.Struct:
					for i, elt := range n.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							if id, ok := kv.Key.(*ast.Ident); ok {
								if obj := info.Uses[id]; obj != nil && isInterfaceType(obj.Type()) {
									checkTimeEscape(kv.Value, "time.Time assigned to interface struct field without .UTC()")
								}
							}
						} else if i < u.NumFields() && isInterfaceType(u.Field(i).Type()) {
							checkTimeEscape(elt, "time.Time assigned to interface struct field without .UTC()")
						}
					}
				}
			case *ast.SendStmt:
				if ct := info.TypeOf(n.Chan); ct != nil {
					if ch, ok := ct.Underlying().(*types.Chan); ok && isInterfaceType(ch.Elem()) {
						checkTimeEscape(n.Value, "time.Time sent on interface channel without .UTC()")
					}
				}
			case *ast.IndexExpr:
				if xt := info.TypeOf(n.X); xt != nil {
					if m, ok := xt.Underlying().(*types.Map); ok && isInterfaceType(m.Key()) {
						checkTimeEscape(n.Index, "time.Time used as interface map index without .UTC()")
					}
				}
			}
			ast.Inspect(n, func(child ast.Node) bool {
				if child == nil || child == n {
					return true
				}
				walk(child)
				return false
			})
		}
		walk(f)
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
		"os":                 {"package x\nimport \"os\"\nvar _ = os.Getenv\n", 1},
		"other-internal":     {"package x\nimport _ \"" + modulePath + "safefs\"\n", 1},
		"time.Now":           {head + "var _ = time.Now\n", 1},
		"time.Local":         {head + "func f() *time.Location { return time.Local }\n", 2},
		"renamed-time":       {"package x\nimport t2 \"time\"\nvar _ = t2.Local\n", 1},
		"Year":               {head + "func f(now time.Time) int { return now.Year() }\n", 1},
		"Local":              {head + "func f(now time.Time) int { return now.Local().Hour() }\n", 2},
		"Format":             {head + "func f(now time.Time) string { return now.Format(\"2006\") }\n", 1},
		"method-value":       {head + "func f(now time.Time) func() int { return now.Day }\n", 1},
		"String-via-fmt":     {head + "func f(now time.Time) string { return now.String() }\n", 1},
		"fmt.Println":        {head + "func f(s string) { fmt.Println(s) }\n", 1},
		"fmt.Printf":         {head + "func f(s string) { fmt.Printf(\"%s\", s) }\n", 1},
		"fmt.Print":          {head + "func f(s string) { fmt.Print(s) }\n", 1},
		"println":            {head + "func f(s string) { println(s) }\n", 1},
		"print":              {head + "func f(s string) { print(s) }\n", 1},
		"AddDate":            {head + "func f(now time.Time) time.Time { return now.AddDate(0, 0, -2) }\n", 1},
		"fmt.Sprint-time":    {head + "func f(now time.Time) string { return fmt.Sprint(now) }\n", 1},
		"fmt.Errorf-time":    {head + "func f(now time.Time) error { return fmt.Errorf(\"%v\", now) }\n", 1},
		"Stringer-time":      {head + "func f(now time.Time) { var _ fmt.Stringer = now }\n", 1},
		"any-slice-time":     {head + "func f(now time.Time) []any { return []any{now} }\n", 1},
		"return-any-time":    {head + "func f(now time.Time) any { return now }\n", 1},
		"funclit-any-time":   {head + "func f(now time.Time) func() any { return func() any { return now } }\n", 1},
		"fmt.Scanln":         {head + "func f() { var s string; fmt.Scanln(&s) }\n", 1},
		"UnmarshalText":      {head + "func f(b []byte) error { var t time.Time; return t.UnmarshalText(b) }\n", 1},
		"ctx-WithTimeout":    {"package x\nimport \"context\"\nvar _ = context.WithTimeout\n", 1},
		"json-time":          {"package x\nimport (\n\t\"encoding/json\"\n\t\"time\"\n)\nfunc f(now time.Time) ([]byte, error) { return json.Marshal(now) }\n", 1},
		"json-struct-time":   {"package x\nimport (\n\t\"encoding/json\"\n\t\"time\"\n)\ntype w struct { T time.Time }\nfunc f(x w) ([]byte, error) { return json.Marshal(x) }\n", 1},
		"multi-ret-assign":   {head + "func id(t time.Time) (int, time.Time) { return 0, t }\nfunc f(now time.Time) any { var i int; var a any; i, a = id(now); _ = i; return a }\n", 1},
		"multi-ret-return":   {head + "func id(t time.Time) (int, time.Time) { return 0, t }\nfunc f(now time.Time) (int, any) { return id(now) }\n", 1},
		"multi-ret-var":      {head + "func id(t time.Time) (int, time.Time) { return 0, t }\nfunc f(now time.Time) { var _, _ any = id(now) }\n", 1},
		"multi-ret-call":     {head + "func id(t time.Time) (string, time.Time) { return \"%v\", t }\nfunc f(now time.Time) string { return fmt.Sprintf(id(now)) }\n", 1},
		"generic-implicit":   {head + "func wrap[T any](x T) string { return fmt.Sprint(x) }\nfunc f(now time.Time) string { return wrap(now) }\n", 1},
		"generic-stringer":   {head + "func callStr[T fmt.Stringer](x T) string { return x.String() }\nfunc f(now time.Time) string { return callStr(now) }\n", 1},
		"generic-box":        {head + "type box[T any] struct { v T }\nfunc (b box[T]) s() string { return fmt.Sprint(b.v) }\nfunc f(now time.Time) string { return box[time.Time]{v: now}.s() }\n", 1},
		"range-assign":       {head + "func f(now time.Time) any { var a any; for _, a = range []time.Time{now} {}; return a }\n", 1},
		"map-comma-ok":       {head + "func f(m map[int]time.Time) any { var a any; var ok bool; a, ok = m[0]; _ = ok; return a }\n", 1},
		"ptr-struct-complit": {head + "type s struct { a any }\nfunc f(now time.Time) []*s { return []*s{{now}} }\n", 1},
		"defined-time-type":  {head + "type T time.Time\nfunc f(now time.Time) string { return fmt.Sprint(T(now)) }\n", 1},
		"map-any-index":      {head + "func f(now time.Time) { m := map[any]int{}; m[now] = 1 }\n", 1},
		"map-stringer-index": {head + "func f(now time.Time) { m := map[fmt.Stringer]int{}; m[now] = 1 }\n", 1},
		"allowed-UTC":        {head + "func f(now time.Time) int { return now.UTC().Year() + now.UTC().YearDay() }\n", 0},
		"allowed-Unix":       {head + "func f(now time.Time) int64 { return now.Unix() + now.Add(0).UTC().Unix() }\n", 0},
		"allowed-Sprint-UTC": {head + "func f(now time.Time) string { return fmt.Sprint(now.UTC()) }\n", 0},
		"allowed-ctx-bg":     {"package x\nimport \"context\"\nvar _ = context.Background\n", 0},
		"allowed-Fprintf":    {head + "func f(s string) string { var b strings.Builder; fmt.Fprintf(&b, \"%s\", s); return b.String() }\n", 0},
	} {
		if got := checkPure(t, im, "control/"+name, map[string]string{"x.go": c.src}); len(got) != c.want {
			t.Errorf("control %s: want %d findings, got %q", name, c.want, got)
		}
	}
}
