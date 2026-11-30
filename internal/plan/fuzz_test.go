//go:build linux || darwin

package plan

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
)

// FuzzParse: Parse never panics; whatever it accepts is a plan of valid steps
// with clean absolute dests, and survives a round trip unchanged.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"schema":"sch.plan/v1","steps":[]}`))
	f.Add([]byte(`{"schema":"sch.plan/v1","steps":[{"op":"write_file","dest":"/etc/pip.conf","content":"x","owner":{"uid":0,"gid":0},"mode":"0644","reason":"r"}]}`))
	f.Add([]byte(`{"schema":"sch.plan/v1","steps":[{"op":"move_aside","dest":"/usr/local/bin/npm","owner":{"uid":0,"gid":0},"reason":"r","replace_sha256":"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"}]}`))
	f.Add([]byte(`{"schema":"sch.plan/v1","steps":[{"op":"install_wrapper","dest":"/usr/bin/pip","target":"/usr/local/libexec/supply-chain-hardening/sch","owner":{"uid":0,"gid":0},"mode":"0755","reason":"r"}]}`))
	f.Add([]byte(`{"schema":"sch.plan/v1","steps":[{"op":"write_file","dest":"/etc/../x","content":"x","owner":{"uid":0,"gid":0},"mode":"0644","reason":"r"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParseBytes(data)
		if err != nil {
			return
		}
		if p.Schema != Schema {
			t.Fatal("accepted another schema")
		}
		for i := range p.Steps {
			s := &p.Steps[i]
			if err := s.Validate(); err != nil {
				t.Fatalf("accepted an invalid step: %v", err)
			}
			if CheckPath(s.Dest) != nil || filepath.Clean(s.Dest) != s.Dest {
				t.Fatalf("accepted dest %q", s.Dest)
			}
			if s.Mode != "" {
				m, err := ParseMode(s.Mode)
				if err != nil || m&0o7022 != 0 {
					t.Fatalf("accepted mode %q", s.Mode)
				}
			}
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		q, err := ParseBytes(b)
		if err != nil {
			t.Fatalf("round trip refused: %v", err)
		}
		b2, _ := json.Marshal(q)
		if string(b) != string(b2) {
			t.Fatal("round trip changed the plan")
		}
	})
}

// FuzzAllowlistMatch: a match is always a clean path directly inside, or
// exactly at, an allowlisted path, for an op that rule allows.
func FuzzAllowlistMatch(f *testing.F) {
	for _, s := range []string{"/etc/pip.conf", "/etc//pip.conf", "/etc/pip.conf/", "/usr/local/bin/npm",
		"/usr/local/bin/../bin/npm", "/usr/local/bin/npm/x", "/usr/local/libexec/supply-chain-hardening/a", "/"} {
		f.Add(s, uint8(0))
	}
	ops := []Op{WriteFile, EnsureDir, MoveAside, InstallWrapper, MergeNpmrc, "other"}
	a := DefaultAllowlist()
	f.Fuzz(func(t *testing.T, dest string, opi uint8) {
		op := ops[int(opi)%len(ops)]
		dir, ok := a.Match(op, dest)
		if !ok {
			return
		}
		if CheckPath(dest) != nil || dir != filepath.Dir(dest) {
			t.Fatalf("%s %q matched with dir %q", op, dest, dir)
		}
		found := false
		for _, r := range a.Rules {
			if !slices.Contains(r.Ops, op) {
				continue
			}
			if (!r.Dir && r.Path == dest) || (r.Dir && r.Path == dir && (len(r.Names) == 0 || slices.Contains(r.Names, filepath.Base(dest)))) {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s %q matched no rule", op, dest)
		}
	})
}
