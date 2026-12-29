//go:build linux || darwin

package trust_test

// The macOS ACL parsers, run on Linux CI too (MAC1-6): decision 31's judge
// of the entries a new or rewritten file carries (MAC1-1), whether a rewrite
// keeps a file's ACL (MAC1-2), and the fgetattrlist(2) reply parser with
// crafted and random replies (decision 32: two answers mean "no ACL", every
// other malformed reply is an error).

import (
	"encoding/binary"
	"math/rand"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// Flag and right values from sys/kauth.h (and as macos-15 reported them,
// runs 48429699934 and 48458281333).
const (
	kPermit, kDeny                        = 0x1, 0x2
	fInherited, fFileInherit, fDirInherit = 0x10, 0x20, 0x40
	fOnlyInherit                          = 0x100
	rRead, rWrite, rExecute, rDelete      = 1 << 1, 1 << 2, 1 << 3, 1 << 4
	rAppend, rReadAttr, rWriteAttr        = 1 << 5, 1 << 7, 1 << 8
	rReadExtattr, rWriteExtattr           = 1 << 9, 1 << 10
	rReadSecurity, rWriteSecurity, rChown = 1 << 11, 1 << 12, 1 << 13
	rGenericAll, rGenericWrite            = 1 << 21, 1 << 23
	rGenericRead                          = 1 << 24
)

type ace struct {
	guid          byte
	flags, rights uint32
}

func filesec(order binary.ByteOrder, aces ...ace) []byte {
	b := make([]byte, 44+24*len(aces))
	order.PutUint32(b, 0x012cc16d)
	order.PutUint32(b[36:], uint32(len(aces)))
	for i, a := range aces {
		e := b[44+24*i:]
		e[15] = a.guid
		order.PutUint32(e[16:], a.flags)
		order.PutUint32(e[20:], a.rights)
	}
	return b
}

// Decision 31: an inherited allow entry refuses a file whose mode does not
// let everyone read it, and any allow entry with a right beyond reading
// refuses at every mode. Deny entries only take rights away: never refused
// (MAC1-2), whatever right they deny.
func TestACLDecision31Judge(t *testing.T) {
	le := binary.LittleEndian
	readOnly := uint32(rRead | rExecute | rReadAttr | rReadExtattr | rReadSecurity | rGenericRead)
	for _, c := range []struct {
		name string
		b    []byte
		perm uint32
		want trust.ACLWhy
		at   int
	}{
		{"no entries", filesec(le), 0o600, trust.ACLFine, -1},
		{"read allow, 0644", filesec(le, ace{1, kPermit | fInherited, rRead}), 0o644, trust.ACLFine, -1},
		{"every read right, 0644", filesec(le, ace{1, kPermit | fInherited, readOnly}), 0o644, trust.ACLFine, -1},
		{"read allow, 0600", filesec(le, ace{1, kPermit | fInherited, rRead}), 0o600, trust.ACLReads, 0},
		{"read allow, 0640", filesec(le, ace{1, kPermit | fInherited, rRead}), 0o640, trust.ACLReads, 0},
		{"read allow, 0604 (group kept out by the mode)", filesec(le, ace{1, kPermit | fInherited, rRead}), 0o604, trust.ACLReads, 0},
		{"list only, 0600", filesec(le, ace{1, kPermit | fInherited, rRead}), 0o600, trust.ACLReads, 0},
		{"deny read, 0600", filesec(le, ace{1, kDeny | fInherited, rRead}), 0o600, trust.ACLFine, -1},
		{"deny delete, 0644 (homes)", filesec(binary.BigEndian, ace{1, kDeny, rDelete}), 0o644, trust.ACLFine, -1},
		{"deny readsecurity", filesec(le, ace{1, kDeny | fInherited, rReadSecurity}), 0o600, trust.ACLFine, -1},
		{"deny generic all", filesec(le, ace{1, kDeny | fInherited, rGenericAll}), 0o600, trust.ACLFine, -1},
		{"deny generic read", filesec(le, ace{1, kDeny | fInherited, rGenericRead}), 0o600, trust.ACLFine, -1},
		{"deny then read allow, 0600", filesec(le, ace{1, kDeny | fInherited, rRead}, ace{2, kPermit | fInherited, rRead}), 0o600, trust.ACLReads, 1},
		{"read allow then write allow", filesec(le, ace{1, kPermit | fInherited, rRead}, ace{2, kPermit | fInherited, rWrite}), 0o600, trust.ACLWrites, 1},
		{"deny readsecurity then write allow", filesec(le, ace{1, kDeny | fInherited, rReadSecurity}, ace{2, kPermit | fInherited, rAppend}), 0o644, trust.ACLWrites, 1},
		{"an unknown right counts as a write", filesec(le, ace{1, kPermit | fInherited, 1 << 15}), 0o644, trust.ACLWrites, 0},
		{"unparsed", []byte{1, 2, 3}, 0o644, trust.ACLUnparsed, -1},
	} {
		why, at := trust.ACLJudgeFile(c.b, c.perm)
		if why != c.want || at != c.at {
			t.Errorf("%s: %v at %d; want %v at %d", c.name, why, at, c.want, c.at)
		}
	}
	for _, r := range []uint32{rWrite, rDelete, rAppend, rWriteAttr, rWriteExtattr, rWriteSecurity, rChown, rGenericAll, rGenericWrite} {
		if why, _ := trust.ACLJudgeFile(filesec(le, ace{1, kPermit | fInherited, r}), 0o644); why != trust.ACLWrites {
			t.Errorf("allow %#x on a 0644 file: %v; want ACLWrites", r, why)
		}
	}
}

// A new file inherits a directory's file_inherit entries (only_inherit ones
// too; directory_inherit alone gives a file nothing). The index is the
// entry's place in the directory's ACL, which chmod -a# takes.
func TestACLDecision31NewFile(t *testing.T) {
	le := binary.LittleEndian
	for _, c := range []struct {
		name string
		dir  []byte
		perm uint32
		want trust.ACLWhy
		at   int
	}{
		{"read allow, file_inherit, 0644", filesec(le, ace{1, kPermit | fFileInherit | fDirInherit, rRead}), 0o644, trust.ACLFine, -1},
		{"read allow, file_inherit, 0600", filesec(le, ace{1, kPermit | fFileInherit | fDirInherit, rRead}), 0o600, trust.ACLReads, 0},
		{"after a stock deny, 0600", filesec(le, ace{9, kDeny, rDelete}, ace{1, kPermit | fFileInherit, rRead}), 0o600, trust.ACLReads, 1},
		{"only_inherit", filesec(le, ace{1, kPermit | fFileInherit | fOnlyInherit, rRead}), 0o600, trust.ACLReads, 0},
		{"directory_inherit only", filesec(le, ace{1, kPermit | fDirInherit, rRead | rWrite}), 0o600, trust.ACLFine, -1},
		{"not inheritable write allow", filesec(le, ace{1, kPermit, rWrite}), 0o644, trust.ACLFine, -1},
		{"write allow, file_inherit, 0644", filesec(le, ace{9, kDeny, rDelete}, ace{1, kPermit | fFileInherit, rWrite}), 0o644, trust.ACLWrites, 1},
		{"deny only", filesec(le, ace{1, kDeny | fFileInherit | fDirInherit, rRead}), 0o600, trust.ACLFine, -1},
		{"unparsed", filesec(le, ace{1, kDeny, rRead})[:50], 0o600, trust.ACLUnparsed, -1},
	} {
		why, at := trust.ACLJudgeNewFile(c.dir, c.perm)
		if why != c.want || at != c.at {
			t.Errorf("%s: %v at %d; want %v at %d", c.name, why, at, c.want, c.at)
		}
	}
}

// A file in a directory the same run makes first inherits, through it, the
// entries marked both directory_inherit and file_inherit, unless
// limit_inherit stops them at the first level.
func TestACLDecision31Below(t *testing.T) {
	le := binary.LittleEndian
	const fLimit = 0x80
	dir := filesec(le,
		ace{9, kDeny, rDelete},
		ace{1, kPermit | fFileInherit, rRead},                        // files here only
		ace{2, kPermit | fDirInherit, rRead},                         // directories only
		ace{3, kPermit | fFileInherit | fDirInherit | fLimit, rRead}, // stops at the first level
		ace{4, kPermit | fFileInherit | fDirInherit, rRead},          // reaches every level
	)
	for _, c := range []struct {
		levels int
		at     int
	}{{0, 1}, {1, 4}, {3, 4}} {
		if why, at := trust.ACLJudgeBelow(dir, 0o600, c.levels); why != trust.ACLReads || at != c.at {
			t.Errorf("levels %d: %v at %d; want ACLReads at %d", c.levels, why, at, c.at)
		}
	}
	if why, _ := trust.ACLJudgeBelow(filesec(le, ace{1, kPermit | fFileInherit, rRead}), 0o600, 1); why != trust.ACLFine {
		t.Errorf("file_inherit only, one level down: %v; want ACLFine", why)
	}
	if why, _ := trust.ACLJudgeBelow(dir, 0o644, 2); why != trust.ACLFine {
		t.Errorf("0644 two levels down: %v; want ACLFine", why)
	}
	// A new directory takes the directory_inherit entries; only an allow entry
	// with a right beyond reading refuses it (the walk would refuse it).
	for _, c := range []struct {
		name   string
		dir    []byte
		levels int
		want   trust.ACLWhy
		at     int
	}{
		{"read and search allow", filesec(le, ace{1, kPermit | fDirInherit | fFileInherit, rRead | rExecute}), 0, trust.ACLFine, -1},
		{"add_file allow", filesec(le, ace{9, kDeny, rDelete}, ace{1, kPermit | fDirInherit, rWrite}), 0, trust.ACLWrites, 1},
		{"add_file allow, file_inherit only", filesec(le, ace{1, kPermit | fFileInherit, rWrite}), 0, trust.ACLFine, -1},
		{"limit_inherit: the first level", filesec(le, ace{1, kPermit | fDirInherit | fLimit, rWrite}), 0, trust.ACLWrites, 0},
		{"limit_inherit: not below it", filesec(le, ace{1, kPermit | fDirInherit | fLimit, rWrite}), 1, trust.ACLFine, -1},
		{"add_subdirectory allow, two levels down", filesec(le, ace{1, kPermit | fDirInherit, rAppend}), 2, trust.ACLWrites, 0},
		{"deny add_file", filesec(le, ace{1, kDeny | fDirInherit, rWrite}), 0, trust.ACLFine, -1},
		{"unparsed", []byte{1}, 0, trust.ACLUnparsed, -1},
	} {
		if why, at := trust.ACLJudgeDir(c.dir, c.levels); why != c.want || at != c.at {
			t.Errorf("new directory, %s: %v at %d; want %v at %d", c.name, why, at, c.want, c.at)
		}
	}
}

// MAC1-2: a rewrite (a new file in the same directory) keeps a file's ACL
// when the file's entries are exactly the ones the directory passes on.
func TestACLKept(t *testing.T) {
	le, be := binary.LittleEndian, binary.BigEndian
	denyDir := filesec(le, ace{9, kDeny, rDelete}, ace{1, kDeny | fFileInherit | fDirInherit, rRead})
	for _, c := range []struct {
		name       string
		file, dir  []byte
		kept, okay bool
	}{
		{"no entries", filesec(le), nil, true, true},
		{"inherited deny, same directory", filesec(le, ace{1, kDeny | fInherited, rRead}), denyDir, true, true},
		{"either byte order", filesec(be, ace{1, kDeny | fInherited, rRead}), denyDir, true, true},
		{"inherited allow, same directory", filesec(le, ace{1, kPermit | fInherited, rRead}), filesec(le, ace{1, kPermit | fFileInherit, rRead}), true, true},
		{"its own entry (not inherited)", filesec(le, ace{1, kDeny, rRead}), denyDir, false, true},
		{"the directory no longer has it", filesec(le, ace{1, kDeny | fInherited, rRead}), filesec(le, ace{9, kDeny, rDelete}), false, true},
		{"no directory ACL", filesec(le, ace{1, kDeny | fInherited, rRead}), nil, false, true},
		{"other rights", filesec(le, ace{1, kDeny | fInherited, rRead | rWrite}), denyDir, false, true},
		{"another account", filesec(le, ace{2, kDeny | fInherited, rRead}), denyDir, false, true},
		{"allow, not deny", filesec(le, ace{1, kPermit | fInherited, rRead}), denyDir, false, true},
		{"one more entry", filesec(le, ace{1, kDeny | fInherited, rRead}, ace{2, kDeny | fInherited, rRead}), denyDir, false, true},
		{"order", filesec(le, ace{2, kDeny | fInherited, rRead}, ace{1, kDeny | fInherited, rRead}),
			filesec(le, ace{1, kDeny | fFileInherit, rRead}, ace{2, kDeny | fFileInherit, rRead}), false, true},
		{"file unparsed", []byte{0}, denyDir, false, false},
		{"directory unparsed", filesec(le, ace{1, kDeny | fInherited, rRead}), []byte{0}, false, false},
	} {
		kept, ok := trust.ParseACLKept(c.file, c.dir, 0o600)
		if kept != c.kept || ok != c.okay {
			t.Errorf("%s: kept %v ok %v; want %v %v", c.name, kept, ok, c.kept, c.okay)
		}
	}
	// Read grants on a file everyone may read: dropping them changes no
	// reader, so a rewrite keeps who may read it (an inherited one whose
	// directory entry was removed, as a way out leaves it, or one of its own).
	for _, c := range []struct {
		name string
		file []byte
		perm uint32
		kept bool
	}{
		{"stale inherited read grant, 0644", filesec(le, ace{1, kPermit | fInherited, rRead}), 0o644, true},
		{"read grants of its own, 0644", filesec(le, ace{1, kPermit, rRead | rReadAttr}, ace{2, kPermit, rExecute}), 0o644, true},
		{"read grant of its own, 0640", filesec(le, ace{1, kPermit, rRead}), 0o640, false},
		{"read grant of its own, 0604", filesec(le, ace{1, kPermit, rRead}), 0o604, false},
		{"read and write grant, 0644", filesec(le, ace{1, kPermit, rRead | rWrite}), 0o644, false},
		{"a deny of its own, 0644", filesec(le, ace{1, kDeny, rRead}), 0o644, false},
		{"read grant and a deny, 0644", filesec(le, ace{1, kPermit, rRead}, ace{2, kDeny | fInherited, rRead}), 0o644, false},
	} {
		if kept, ok := trust.ParseACLKept(c.file, nil, c.perm); kept != c.kept || !ok {
			t.Errorf("%s: kept %v ok %v; want %v", c.name, kept, ok, c.kept)
		}
	}
}

// reply builds an fgetattrlist reply in the host's order: the length, the
// returned set, then the ACL's attrreference_t, in a buffer of size n.
func reply(size int, total, set uint32, off int32, n uint32) []byte {
	b := make([]byte, size)
	o := binary.NativeEndian
	if size >= 4 {
		o.PutUint32(b, total)
	}
	if size >= 8 {
		o.PutUint32(b[4:], set)
	}
	if size >= 32 {
		o.PutUint32(b[24:], uint32(off))
		o.PutUint32(b[28:], n)
	}
	return b
}

// checkReply is what the parser must keep to: an answer is a slice of the
// reply that starts after the fixed part and ends inside the reply's own
// length, and nil with no error only when the returned set lacks the ACL.
func checkReply(t *testing.T, b []byte) ([]byte, error) {
	t.Helper()
	got, err := trust.ReplyACL(b)
	switch {
	case err != nil && got != nil:
		t.Fatalf("an error and an ACL: %v", err)
	case err == nil && got == nil:
		if len(b) < 32 || binary.NativeEndian.Uint32(b[4:])&trust.AttrCmnExtendedSecurity != 0 {
			t.Fatalf("no ACL and no error, with the ACL bit set (reply % x)", b[:min(len(b), 32)])
		}
	case err == nil:
		start := cap(b) - cap(got) // where got starts in b (the fuzz engine's inputs have spare capacity)
		total := int(binary.NativeEndian.Uint32(b))
		if start < 32 || start+len(got) > total || total > len(b) {
			t.Fatalf("ACL at [%d:%d] of a reply of %d (buffer %d)", start, start+len(got), total, len(b))
		}
	}
	return got, err
}

func TestReplyACLCrafted(t *testing.T) {
	const size, sec = 16 << 10, trust.AttrCmnExtendedSecurity
	for _, c := range []struct {
		name               string
		b                  []byte
		wantNil, wantError bool
	}{
		{"empty buffer", nil, true, true},
		{"buffer of 31", reply(31, 31, sec, 8, 4), true, true},
		{"total 0", reply(size, 0, sec, 8, 4), true, true},
		{"total 31", reply(size, 31, sec, 8, 4), true, true},
		{"total past the buffer", reply(size, size+1, sec, 8, 4), true, true},
		{"total 2^32-1", reply(size, 0xffffffff, sec, 8, 4), true, true},
		{"no ACL bit (FAT, ExFAT)", reply(size, 32, 0, 8, 4), true, false},
		{"no ACL bit, other bits set", reply(size, 32, ^uint32(sec), 0, 0), true, false},
		{"ACL bit, length 0", reply(size, 32, sec, 8, 0), true, true},
		{"offset negative", reply(size, 64, sec, -8, 4), true, true},
		{"offset 4 (inside the fixed part)", reply(size, 64, sec, 4, 4), true, true},
		{"offset+length past total", reply(size, 64, sec, 8, 33), true, true},
		{"length 2^32-1", reply(size, 64, sec, 8, 0xffffffff), true, true},
		{"offset and length at their largest", reply(size, size, sec, 0x7fffffff, 0xffffffff), true, true},
		{"exact fit", reply(size, 64, sec, 8, 32), false, false},
		{"the whole buffer", reply(size, size, sec, 8, size-32), false, false},
	} {
		got, err := checkReply(t, c.b)
		if (got == nil) != c.wantNil || (err != nil) != c.wantError {
			t.Errorf("%s: nil=%v err=%v; want nil=%v err=%v", c.name, got == nil, err, c.wantNil, c.wantError)
		}
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 200000; i++ {
		size := 1 << 10
		total := uint32(rng.Intn(size + 64))
		off := int32(rng.Intn(1<<12) - 1<<11)
		n := uint32(rng.Intn(1 << 11))
		if rng.Intn(8) == 0 {
			n = rng.Uint32()
		}
		checkReply(t, reply(size, total, uint32(rng.Intn(2))*sec, off, n))
	}
}

// FuzzReplyACL feeds the reply parser, then the ACL parsers, any bytes: no
// panic, and the reply rule checkReply holds.
func FuzzReplyACL(f *testing.F) {
	f.Add(reply(64, 64, trust.AttrCmnExtendedSecurity, 8, 32))
	f.Add(reply(32, 32, 0, 0, 0))
	r := reply(100, 100, trust.AttrCmnExtendedSecurity, 8, 68)
	copy(r[32:], filesec(binary.NativeEndian, ace{1, kPermit | fFileInherit, rRead}))
	f.Add(r)
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := checkReply(t, b)
		if err != nil || got == nil {
			return
		}
		trust.ACLJudgeFile(got, 0o600)
		trust.ACLJudgeNewFile(got, 0o644)
		trust.ParseACLKept(got, got, 0o644)
		trust.ACLEntries(got)
	})
}

// L4 parser: an ACL entry that permits a write right is refused; deny
// entries and "no ACL" are not; anything unparseable is refused.
func TestACLParser(t *testing.T) {
	build := func(order binary.ByteOrder, count uint32, aces ...[2]uint32) []byte {
		b := make([]byte, 44+24*len(aces))
		order.PutUint32(b, 0x012cc16d)
		order.PutUint32(b[36:], count)
		for i, a := range aces {
			order.PutUint32(b[44+24*i+16:], a[0])
			order.PutUint32(b[44+24*i+20:], a[1])
		}
		return b
	}
	const permit, deny = 1, 2
	const addFile, deleteChild, readData, generic = 1 << 2, 1 << 6, 1 << 1, 1 << 23
	for _, c := range []struct {
		name        string
		b           []byte
		permits, ok bool
	}{
		{"permit add_file", build(binary.BigEndian, 1, [2]uint32{permit, addFile}), true, true},
		{"permit delete_child, little-endian", build(binary.LittleEndian, 1, [2]uint32{permit, deleteChild}), true, true},
		{"permit generic write", build(binary.BigEndian, 1, [2]uint32{permit, generic}), true, true},
		{"inherited permit write", build(binary.BigEndian, 2, [2]uint32{deny, readData}, [2]uint32{permit | 1<<4, addFile}), true, true},
		{"deny delete (home directories)", build(binary.BigEndian, 1, [2]uint32{deny, 1 << 4}), false, true},
		{"permit read only", build(binary.BigEndian, 1, [2]uint32{permit, readData}), false, true},
		{"permit generic_all", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 21}), true, true},
		{"permit write_security", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 12}), true, true},
		{"permit take_ownership", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 13}), true, true},
		{"permit delete", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 4}), true, true},
		{"permit append/add_subdirectory", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 5}), true, true},
		{"permit write_attributes", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 8}), true, true},
		{"permit write_extattributes", build(binary.BigEndian, 1, [2]uint32{permit, 1 << 10}), true, true},
		{"permit every read right", build(binary.BigEndian, 1, [2]uint32{permit, 1<<1 | 1<<3 | 1<<7 | 1<<9 | 1<<11 | 1<<20}), false, true},
		{"no ACL", build(binary.BigEndian, 0xffffffff), false, true},
		{"empty ACL", build(binary.BigEndian, 0), false, true},
		{"bad magic", append([]byte{1, 2, 3, 4}, make([]byte, 40)...), false, false},
		{"truncated", build(binary.BigEndian, 3, [2]uint32{permit, readData}), false, false},
		{"short", []byte{1, 2}, false, false},
	} {
		permits, ok := trust.ACLPermitsWrite(c.b)
		if permits != c.permits || ok != c.ok {
			t.Errorf("%s: permits %v ok %v; want %v %v", c.name, permits, ok, c.permits, c.ok)
		}
	}
}

// S3C2R2-4, macOS: HasACL counts any entry, allow or deny (a rewrite drops a
// deny entry too, and whoever it denied could then read the file); "no ACL"
// and an empty one count none; anything unparseable counts as an ACL.
func TestACLEntries(t *testing.T) {
	build := func(order binary.ByteOrder, count uint32, n int) []byte {
		b := make([]byte, 44+24*n)
		order.PutUint32(b, 0x012cc16d)
		order.PutUint32(b[36:], count)
		return b
	}
	for _, c := range []struct {
		name string
		b    []byte
		n    int
		ok   bool
	}{
		{"one entry", build(binary.BigEndian, 1, 1), 1, true},
		{"two entries, little-endian", build(binary.LittleEndian, 2, 2), 2, true},
		{"no ACL", build(binary.BigEndian, 0xffffffff, 0), 0, true},
		{"empty ACL", build(binary.BigEndian, 0, 0), 0, true},
		{"truncated", build(binary.BigEndian, 3, 1), 0, false},
		{"bad magic", append([]byte{1, 2, 3, 4}, make([]byte, 40)...), 0, false},
		{"short", []byte{1, 2}, 0, false},
	} {
		if n, ok := trust.ACLEntries(c.b); n != c.n || ok != c.ok {
			t.Errorf("%s: %d %v; want %d %v", c.name, n, ok, c.n, c.ok)
		}
	}
}

// 2d-macos-acl: which entries a new file in a directory inherits (any with
// file_inherit, allow or deny; only_inherit too; an entry already inherited
// whose file_inherit is clear is not passed on), and whether a file's ACL
// grants anything (any allow entry refuses a 0600 file, decision 31). The
// flag values are what macos-15
// reported (run 48429699934): 0x21 allow+file_inherit, 0x121 with
// only_inherit, 0x22 deny+file_inherit, 0x41 allow+directory_inherit, 0x11
// an allow entry a new file inherited. Unparseable counts as both.
func TestACLInheritsAndGrants(t *testing.T) {
	build := func(order binary.ByteOrder, count uint32, aces ...[2]uint32) []byte {
		b := make([]byte, 44+24*len(aces))
		order.PutUint32(b, 0x012cc16d)
		order.PutUint32(b[36:], count)
		for i, a := range aces {
			order.PutUint32(b[44+24*i+16:], a[0])
			order.PutUint32(b[44+24*i+20:], a[1])
		}
		return b
	}
	const read = 1 << 1
	for _, c := range []struct {
		name                     string
		b                        []byte
		inherits, grants, parsed bool
	}{
		{"allow, file_inherit", build(binary.LittleEndian, 1, [2]uint32{0x21, read}), true, true, true},
		{"allow, file_inherit, only_inherit", build(binary.LittleEndian, 1, [2]uint32{0x121, read}), true, true, true},
		{"deny, file_inherit", build(binary.LittleEndian, 1, [2]uint32{0x22, read}), true, false, true},
		{"allow, directory_inherit only", build(binary.LittleEndian, 1, [2]uint32{0x41, 0xe}), false, true, true},
		{"inherited allow (a new file's)", build(binary.LittleEndian, 1, [2]uint32{0x11, read}), false, true, true},
		{"deny delete (home directories)", build(binary.BigEndian, 1, [2]uint32{0x2, 1 << 4}), false, false, true},
		{"deny then inheriting allow, big-endian", build(binary.BigEndian, 2, [2]uint32{0x2, read}, [2]uint32{0x21, read}), true, true, true},
		{"no ACL", build(binary.LittleEndian, 0xffffffff), false, false, true},
		{"empty ACL", build(binary.LittleEndian, 0), false, false, true},
		{"truncated", build(binary.LittleEndian, 2, [2]uint32{0x21, read}), false, false, false},
		{"bad magic", append([]byte{1, 2, 3, 4}, make([]byte, 40)...), false, false, false},
	} {
		inh, ok1 := trust.ParseACLInherits(c.b)
		why, _ := trust.ACLJudgeFile(c.b, 0o600)
		gr, ok2 := why == trust.ACLReads || why == trust.ACLWrites, why != trust.ACLUnparsed
		if inh != c.inherits || gr != c.grants || ok1 != c.parsed || ok2 != c.parsed {
			t.Errorf("%s: inherits %v grants %v parsed %v %v; want %v %v %v", c.name, inh, gr, ok1, ok2, c.inherits, c.grants, c.parsed)
		}
	}
}

// I-a: freadlink is trapped only on a kernel that has it (macOS 13 = Darwin 22).
func TestFreadlinkGate(t *testing.T) {
	for rel, ok := range map[string]bool{"22.6.0": true, "23.0.0": true, "24.1.0": true, "25.0.0": true,
		"21.6.0": false, "20.1.0": false, "": false, "garbage": false, "2x.1": false} {
		if trust.FreadlinkSupported(rel) != ok {
			t.Errorf("%q: %v", rel, !ok)
		}
	}
}
