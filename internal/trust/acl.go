//go:build linux || darwin

package trust

import (
	"encoding/binary"
	"errors"
	"slices"
)

// The macOS ACL format (sys/kauth.h) and the fgetattrlist(2) reply that
// carries it. These parsers build on Linux too, so Linux CI runs their tests
// and fuzz targets (MAC1-6); only darwin code calls them.
//
// The ACL rights that let someone change a file or a directory's entries:
// write/add_file, delete, append/add_subdirectory, delete_child, write
// attributes, write extended attributes, write security, take ownership, and
// the generic all and write rights.
const (
	aceKindMask    = 0xf
	acePermit      = 1
	aceDeny        = 2
	aceInherited   = 1 << 4 // KAUTH_ACE_INHERITED: the entry came from the directory
	aceFileInherit = 1 << 5 // KAUTH_ACE_FILE_INHERIT: every file made in the directory gets the entry
	aceDirInherit  = 1 << 6 // KAUTH_ACE_DIRECTORY_INHERIT: every directory made in it gets the entry
	aceLimit       = 1 << 7 // KAUTH_ACE_LIMIT_INHERIT: the directory that gets it passes it on no further
	aclFilesecMag  = 0x012cc16d
	aclNoACL       = 0xffffffff
	aceWriteRights = 1<<2 | 1<<4 | 1<<5 | 1<<6 | 1<<8 | 1<<10 | 1<<12 | 1<<13 | 1<<21 | 1<<23
	// aceReadRights are the rights that only read: read data (list), execute
	// (search), read attributes, read extended attributes, read security,
	// synchronize, generic execute and generic read. Any other bit in an
	// allow entry counts as one that can change the file (decision 31).
	aceReadRights = 1<<1 | 1<<3 | 1<<7 | 1<<9 | 1<<11 | 1<<20 | 1<<22 | 1<<24
)

// aclEntry is one entry of a kauth_filesec.
type aclEntry struct {
	guid   [16]byte // the user or group it applies to
	flags  uint32   // kind (allow, deny) and inheritance
	rights uint32
}

// aclParse parses a kauth_filesec (either byte order: big-endian on disk,
// the host's order from getattrlist) into its entries. A filesec that says
// it has no ACL gives none. ok is false when it cannot be parsed.
func aclParse(b []byte) (es []aclEntry, ok bool) {
	const head = 4 + 16 + 16 + 4 + 4 // magic, owner guid, group guid, entry count, flags
	if len(b) < head {
		return nil, false
	}
	var order binary.ByteOrder = binary.BigEndian
	if order.Uint32(b) != aclFilesecMag {
		order = binary.LittleEndian
		if order.Uint32(b) != aclFilesecMag {
			return nil, false
		}
	}
	count := order.Uint32(b[36:])
	if count == aclNoACL {
		return nil, true
	}
	const ace = 16 + 4 + 4 // applicable guid, flags, rights
	if count > 1024 || len(b) < head+int(count)*ace {
		return nil, false
	}
	es = make([]aclEntry, count)
	for i := range es {
		e := b[head+i*ace:]
		copy(es[i].guid[:], e[:16])
		es[i].flags, es[i].rights = order.Uint32(e[16:]), order.Uint32(e[20:])
	}
	return es, true
}

// aclEntries parses a kauth_filesec's header: how many entries it has. ok
// is false when it cannot be parsed.
func aclEntries(b []byte) (n int, ok bool) {
	es, ok := aclParse(b)
	return len(es), ok
}

// aclPermitsWrite reports whether any entry of a kauth_filesec permits a
// write right. ok is false when it cannot be parsed.
func aclPermitsWrite(b []byte) (permits, ok bool) {
	return aclAny(b, func(e aclEntry) bool { return e.flags&aceKindMask == acePermit && e.rights&aceWriteRights != 0 })
}

// aclFirstWrite is aclPermitsWrite with the index of the first entry that
// permits a write right, as ls -le numbers it and chmod -a# takes it (-1
// when none does), so the trust walk's refusal can name it (MAC2-4). ok is
// false when it cannot be parsed.
func aclFirstWrite(b []byte) (at int, ok bool) {
	es, ok := aclParse(b)
	for i, e := range es {
		if e.flags&aceKindMask == acePermit && e.rights&aceWriteRights != 0 {
			return i, ok
		}
	}
	return -1, ok
}

// aclInherits reports whether any entry of a directory's kauth_filesec is
// copied into the files made in it (file_inherit), allow or deny. ok is
// false when it cannot be parsed.
func aclInherits(b []byte) (inherits, ok bool) {
	return aclAny(b, func(e aclEntry) bool { return e.flags&aceFileInherit != 0 })
}

// aclAny reports whether any entry of a kauth_filesec matches. ok is false
// when it cannot be parsed.
func aclAny(b []byte, match func(aclEntry) bool) (found, ok bool) {
	es, ok := aclParse(b)
	for _, e := range es {
		if match(e) {
			return true, ok
		}
	}
	return false, ok
}

// ACLWhy is what decision 31 makes of the ACL entries a file carries, or a
// new file would inherit, for the file's mode.
type ACLWhy int

const (
	ACLFine     ACLWhy = iota // nothing in the entries reaches past the mode
	ACLReads                  // an allow entry grants reading, and the mode does not let everyone read
	ACLWrites                 // an allow entry grants a right beyond reading: write, append, delete, attributes, security, owner
	ACLUnparsed               // the ACL cannot be parsed
)

// aclJudge applies decision 31 to the entries es of a file of mode perm. An
// allow entry with a right beyond reading refuses at any mode; one that only
// reads refuses unless the mode lets owner, group and others read (0644: a
// read grant adds nothing there; 0604 keeps the file's group out, which an
// entry could let in). Deny entries only take rights away and are kept. It
// returns the first deciding entry's index in es (-1 for ACLFine), the graver
// reason first.
func aclJudge(es []aclEntry, perm uint32) (ACLWhy, int) {
	reads := -1
	for i, e := range es {
		if e.flags&aceKindMask != acePermit {
			continue
		}
		if e.rights&^aceReadRights != 0 {
			return ACLWrites, i
		}
		if reads < 0 {
			reads = i
		}
	}
	if reads >= 0 && perm&0o444 != 0o444 {
		return ACLReads, reads
	}
	return ACLFine, -1
}

// aclJudgeFile applies decision 31 to every entry of a file's kauth_filesec
// at mode perm, with the deciding entry's index in that ACL.
func aclJudgeFile(b []byte, perm uint32) (ACLWhy, int) {
	es, ok := aclParse(b)
	if !ok {
		return ACLUnparsed, -1
	}
	return aclJudge(es, perm)
}

// aclInheritedBy returns the entries of a directory's ACL that a new file
// made in it inherits (those with file_inherit, in order; only_inherit ones
// included), and the index of each in the directory's ACL.
func aclInheritedBy(dir []aclEntry) ([]aclEntry, []int) {
	var es []aclEntry
	var at []int
	for i, e := range dir {
		if e.flags&aceFileInherit != 0 {
			es = append(es, e)
			at = append(at, i)
		}
	}
	return es, at
}

// aclJudgeNewFile applies decision 31 to the entries a new file of mode perm
// would inherit from a directory with kauth_filesec dir, with the deciding
// entry's index in the directory's ACL (what ls -le numbers and chmod -a#
// takes).
func aclJudgeNewFile(dir []byte, perm uint32) (ACLWhy, int) {
	return aclJudgeThrough(dir, perm, 0, aceFileInherit)
}

// aclJudgeNewFileBelow is aclJudgeNewFile for a new file levels directories
// below dir, every one of them new (made by the same run).
func aclJudgeNewFileBelow(dir []byte, perm uint32, levels int) (ACLWhy, int) {
	return aclJudgeThrough(dir, perm, levels, aceFileInherit)
}

// aclJudgeNewDirBelow judges the entries a new directory levels new
// directories below dir (0: in dir) would take. Only an allow entry with a
// right beyond reading refuses: the trust walk would refuse the directory
// (platformJudge), so it would be made for nothing. A directory's mode does
// not mask entries either, but read-only ones are kept on directories
// (decision 31 judges the files in them).
func aclJudgeNewDirBelow(dir []byte, levels int) (ACLWhy, int) {
	return aclJudgeThrough(dir, 0o777, levels, aceDirInherit)
}

// aclJudgeThrough judges, at mode perm, the entries a new file (kind
// aceFileInherit) or directory (aceDirInherit) levels new directories below
// dir takes from dir, with the deciding entry's index in dir's ACL. A new
// directory takes the entries marked directory_inherit and keeps their
// inheritance flags unless limit_inherit is set; a new file takes those
// marked file_inherit (xnu kauth_acl_inherit). So below the first level only
// entries marked directory_inherit, without limit_inherit, reach.
func aclJudgeThrough(dir []byte, perm uint32, levels int, kind uint32) (ACLWhy, int) {
	des, ok := aclParse(dir)
	if !ok {
		return ACLUnparsed, -1
	}
	var es []aclEntry
	var at []int
	for i, e := range des {
		if e.flags&kind != 0 && (levels == 0 || e.flags&aceDirInherit != 0 && e.flags&aceLimit == 0) {
			es = append(es, e)
			at = append(at, i)
		}
	}
	why, i := aclJudge(es, perm)
	if i >= 0 {
		i = at[i]
	}
	return why, i
}

// aclKept reports whether a rewrite of a file of mode perm with
// kauth_filesec file, made as a new file in a directory with kauth_filesec
// dir (nil: none), keeps who may read it: the file has no entries, or exactly
// the entries the directory passes to a new file, each inherited, in the same
// order, for the same account, kind and rights (MAC1-2: a file that inherited
// deny entries gets them again), or only read grants while its mode lets
// everyone read (dropping them changes no reader: its own, or inherited ones
// its directory no longer passes on, as after a way out). What the rewrite
// itself inherits is judged when it is made. ok is false when either cannot
// be parsed.
func aclKept(file, dir []byte, perm uint32) (kept, ok bool) {
	fes, ok := aclParse(file)
	if !ok {
		return false, false
	}
	if len(fes) == 0 {
		return true, true
	}
	if perm&0o444 == 0o444 && !slices.ContainsFunc(fes, func(e aclEntry) bool {
		return e.flags&aceKindMask != acePermit || e.rights&^aceReadRights != 0
	}) {
		return true, true
	}
	var des []aclEntry
	if dir != nil {
		if des, ok = aclParse(dir); !ok {
			return false, false
		}
	}
	inh, _ := aclInheritedBy(des)
	if len(inh) != len(fes) {
		return false, true
	}
	for i, f := range fes {
		d := inh[i]
		if f.flags&aceInherited == 0 || f.flags&aceKindMask != d.flags&aceKindMask || f.guid != d.guid || f.rights != d.rights {
			return false, true
		}
	}
	return true, true
}

// attrCmnExtendedSecurity is ATTR_CMN_EXTENDED_SECURITY (sys/attr.h), here
// so the reply parser builds on Linux; a darwin test checks it against x/sys.
const attrCmnExtendedSecurity = 0x00400000

// replyACL takes the ACL out of an fgetattrlist(2) reply for
// ATTR_CMN_RETURNED_ATTRS|ATTR_CMN_EXTENDED_SECURITY, packed with
// FSOPT_PACK_INVAL_ATTRS, in the host's byte order: its length (4 bytes), the
// attribute set returned (20), then ATTR_CMN_EXTENDED_SECURITY's
// attrreference_t (an offset from the reference itself, and a length).
// Decision 32: a reply whose returned set leaves the ACL bit clear means no
// ACL. It is xnu's answer for every file that has none, on APFS too: xnu sets
// the bit only when the filesystem filled in an ACL (vfs_attrlist.c in
// xnu-11417, MAC2-3), and FAT and ExFAT, which keep none, answer so as well
// (MEASURED by review 1). aclParse reads a filesec whose entry count is
// KAUTH_FILESEC_NOACL as no entries too: kauth.h defines it as "no ACL".
// Any malformed reply is an error: a size under the fixed part or over the
// buffer, an ACL outside the reply, or the bit set with an ACL of length 0
// (xnu sets it only with a filesec, at least its 44-byte header).
func replyACL(buf []byte) ([]byte, error) {
	const set, ref = 4, 24
	if len(buf) < ref+8 {
		return nil, errors.New("fgetattrlist returned a reply of an unexpected size")
	}
	order := binary.NativeEndian
	total := order.Uint32(buf)
	if total < ref+8 || uint64(total) > uint64(len(buf)) {
		return nil, errors.New("fgetattrlist returned a reply of an unexpected size")
	}
	if order.Uint32(buf[set:])&attrCmnExtendedSecurity == 0 {
		return nil, nil
	}
	off, n := int64(int32(order.Uint32(buf[ref:]))), int64(order.Uint32(buf[ref+4:]))
	if n == 0 {
		return nil, errors.New("fgetattrlist returned the ACL attribute with no ACL")
	}
	if off < 8 || ref+off+n > int64(total) {
		return nil, errors.New("fgetattrlist returned an ACL outside its reply")
	}
	return buf[ref+off : ref+off+n], nil
}
