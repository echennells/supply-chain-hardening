//go:build linux || darwin

package plan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/runas"
)

// The test binary is its own runas child.
func TestMain(m *testing.M) {
	if code, ok := runas.Main(os.Args, Handlers(), os.Stdin, os.Stdout, os.Stderr); ok {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func str(s string) *string { return &s }

func hexsum(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }

var rootOwner = &Owner{UID: 0, GID: 0}

func validStep() Step {
	return Step{Op: WriteFile, Dest: "/etc/pip.conf", Content: str("x"), Owner: rootOwner, Mode: "0644", Reason: "r"}
}

func planJSON(t *testing.T, steps ...Step) []byte {
	t.Helper()
	b, err := json.Marshal(Plan{Schema: Schema, Steps: steps})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParse(t *testing.T) {
	p, err := ParseBytes(planJSON(t, validStep())) // CONTROL
	if err != nil || len(p.Steps) != 1 {
		t.Fatalf("%v %v", p, err)
	}
	secret := "TOPSECRET-value"
	bad := map[string]string{
		"not json":       "root:" + secret + ":19000:0:99999:7:::\n",
		"empty":          "",
		"wrong schema":   `{"schema":"sch.plan/v0","steps":[]}`,
		"unknown field":  `{"schema":"sch.plan/v1","steps":[],"auths":{"x":"` + secret + `"}}`,
		"trailing":       `{"schema":"sch.plan/v1","steps":[]} {"x":1}`,
		"wrong type":     `{"schema":"sch.plan/v1","steps":[{"op":"write_file","dest":"/etc/pip.conf","owner":{"uid":"` + secret + `"}}]}`,
		"cut short":      `{"schema":"sch.plan/v1","steps":[`,
		"secret in op":   `{"schema":"sch.plan/v1","steps":[{"op":"` + secret + `","dest":"/x","owner":{"uid":0,"gid":0},"reason":"r"}]}`,
		"secret in mode": `{"schema":"sch.plan/v1","steps":[{"op":"write_file","dest":"/x","content":"","owner":{"uid":0,"gid":0},"mode":"` + secret + `","reason":"r"}]}`,
		"secret in dest": `{"schema":"sch.plan/v1","steps":[{"op":"write_file","dest":"` + secret + `","content":"","owner":{"uid":0,"gid":0},"mode":"0644","reason":"r"}]}`,
		"secret in hash": `{"schema":"sch.plan/v1","steps":[{"op":"write_file","dest":"/x","content":"","owner":{"uid":0,"gid":0},"mode":"0644","replace_sha256":"` + secret + `","reason":"r"}]}`,
		"secret reason":  `{"schema":"sch.plan/v1","steps":[{"op":"write_file","dest":"/x","content":"","owner":{"uid":0,"gid":0},"mode":"0644","reason":"` + secret + `\n"}]}`,
	}
	for name, in := range bad {
		_, err := Parse(strings.NewReader(in))
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "root:") {
			t.Fatalf("%s: error quotes the input: %v", name, err)
		}
	}
	big := bytes.Repeat([]byte(" "), MaxPlanBytes+1)
	if _, err := Parse(bytes.NewReader(big)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("big: %v", err)
	}
}

func TestStepValidate(t *testing.T) {
	mod := func(f func(*Step)) Step { s := validStep(); f(&s); return s }
	bad := map[string]Step{
		"unknown op":         mod(func(s *Step) { s.Op = "chmod" }),
		"relative dest":      mod(func(s *Step) { s.Dest = "etc/pip.conf" }),
		"dotdot dest":        mod(func(s *Step) { s.Dest = "/etc/../tmp/x" }),
		"double slash":       mod(func(s *Step) { s.Dest = "/etc//pip.conf" }),
		"trailing slash":     mod(func(s *Step) { s.Dest = "/etc/pip.conf/" }),
		"root dest":          mod(func(s *Step) { s.Dest = "/" }),
		"nul dest":           mod(func(s *Step) { s.Dest = "/etc/pip\x00.conf" }),
		"no owner":           mod(func(s *Step) { s.Owner = nil }),
		"negative uid":       mod(func(s *Step) { s.Owner = &Owner{UID: -1} }),
		"mode no 0":          mod(func(s *Step) { s.Mode = "644" }),
		"mode 0o":            mod(func(s *Step) { s.Mode = "0o644" }),
		"mode group-write":   mod(func(s *Step) { s.Mode = "0664" }),
		"mode other-write":   mod(func(s *Step) { s.Mode = "0646" }),
		"mode setuid":        mod(func(s *Step) { s.Mode = "4755" }),
		"mode 5 digits":      mod(func(s *Step) { s.Mode = "04755" }),
		"mode missing":       mod(func(s *Step) { s.Mode = "" }),
		"no content":         mod(func(s *Step) { s.Content = nil }),
		"target on write":    mod(func(s *Step) { s.Target = "/usr/bin/sch" }),
		"empty reason":       mod(func(s *Step) { s.Reason = "" }),
		"two-line reason":    mod(func(s *Step) { s.Reason = "a\nb" }),
		"reason with ESC":    mod(func(s *Step) { s.Reason = "a\x1b[2Jb" }),
		"replace uppercase":  mod(func(s *Step) { s.Replace = strings.ToUpper(hexsum("x")) }),
		"replace short":      mod(func(s *Step) { s.Replace = "abcd" }),
		"content on mkdir":   {Op: EnsureDir, Dest: "/etc/uv", Content: str(""), Owner: rootOwner, Mode: "0755", Reason: "r"},
		"replace on mkdir":   {Op: EnsureDir, Dest: "/etc/uv", Owner: rootOwner, Mode: "0755", Reason: "r", Replace: hexsum("x")},
		"mode on move":       {Op: MoveAside, Dest: "/usr/local/bin/npm", Owner: rootOwner, Mode: "0755", Reason: "r"},
		"wrapper no target":  {Op: InstallWrapper, Dest: "/usr/local/bin/npm", Owner: rootOwner, Mode: "0755", Reason: "r"},
		"wrapper rel target": {Op: InstallWrapper, Dest: "/usr/local/bin/npm", Target: "sch", Owner: rootOwner, Mode: "0755", Reason: "r"},
	}
	for name, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := ParseBytes(planJSON(t, s)); err == nil {
			t.Errorf("%s: plan accepted", name)
		}
	}
	good := []Step{ // CONTROLS
		validStep(),
		mod(func(s *Step) { s.Replace = hexsum("old"); s.Mode = "0600" }),
		{Op: EnsureDir, Dest: "/etc/uv", Owner: rootOwner, Mode: "0755", Reason: "r"},
		{Op: MoveAside, Dest: "/usr/local/bin/npm", Owner: rootOwner, Reason: "r"},
		{Op: InstallWrapper, Dest: "/usr/local/bin/npm", Target: "/usr/local/libexec/supply-chain-hardening/sch", Owner: rootOwner, Mode: "0755", Reason: "r"},
		{Op: MergeNpmrc, Dest: "/etc/npmrc", Content: str("ignore-scripts=true\n"), Owner: rootOwner, Mode: "0644", Reason: "r"},
	}
	for _, s := range good {
		if err := s.Validate(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
}

func TestAllowlistMatch(t *testing.T) {
	a := DefaultAllowlist()
	allowed := []struct {
		op   Op
		dest string
	}{
		{WriteFile, "/etc/pip.conf"},
		{WriteFile, "/etc/profile.d/supply-chain-hardening.sh"},
		{WriteFile, "/etc/uv/uv.toml"},
		{MergeNpmrc, "/usr/local/etc/npmrc"},
		{EnsureDir, "/etc/uv"},
		{MoveAside, "/usr/local/bin/npm"},
		{InstallWrapper, "/usr/bin/pip3"},
		{InstallWrapper, "/usr/local/cargo/bin/cargo"},
		{WriteFile, "/usr/local/libexec/supply-chain-hardening/record-extra"},
	}
	for _, c := range allowed {
		if _, ok := a.Match(c.op, c.dest); !ok {
			t.Errorf("%s %s refused", c.op, c.dest)
		}
	}
	refusedCases := []struct {
		op   Op
		dest string
	}{
		{WriteFile, "/etc/shadow"},
		{WriteFile, "/etc/cron.daily/x"},
		{WriteFile, "/etc/profile.d/other.sh"},
		{WriteFile, "/etc/pip.conf.d"},
		{WriteFile, "/etc/./pip.conf"},
		{WriteFile, "/etc//pip.conf"},
		{WriteFile, "/etc/uv/../pip.conf"},
		{WriteFile, "/ETC/PIP.CONF"},
		{WriteFile, "etc/pip.conf"},
		{MoveAside, "/etc/pip.conf"},            // right path, wrong op
		{WriteFile, "/usr/local/bin/npm"},       // wrappers dir takes no plain files
		{InstallWrapper, "/usr/local/bin/bash"}, // not a wrapped tool
		{InstallWrapper, "/usr/local/bin/sub/npm"},
		{InstallWrapper, "/usr/local/bin"},
		{InstallWrapper, "/usr/local/cargo/bin/npm"},
		{MergeNpmrc, "/etc/pip.conf"},
		{EnsureDir, "/etc/cron.d"},
		{WriteFile, "/usr/local/libexec/supply-chain-hardening/sub/x"},
		{WriteFile, "/home/u/.npmrc"},
	}
	for _, c := range refusedCases {
		if _, ok := a.Match(c.op, c.dest); ok {
			t.Errorf("%s %q allowed", c.op, c.dest)
		}
	}
	// Resolves: the directory itself, a declared alias, nothing else.
	b := Allowlist{Aliases: map[string]string{"/etc": "/private/etc"}}
	for _, c := range []struct {
		lex, phys string
		ok        bool
	}{
		{"/etc", "/etc", true}, {"/etc/profile.d", "/private/etc/profile.d", true}, {"/etc", "/private/etc", true},
		{"/etc/profile.d", "/etc/cron.daily", false}, {"/etc/profile.d", "/private/etc/cron.daily", false},
		{"/etcx", "/private/etcx", false}, {"/usr/local/bin", "/usr/bin", false},
	} {
		if got := b.Resolves(c.lex, c.phys); got != c.ok {
			t.Errorf("Resolves(%s, %s) = %v", c.lex, c.phys, got)
		}
	}
}
