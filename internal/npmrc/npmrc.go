// Package npmrc merges this project's npm settings into a user's ~/.npmrc as
// v2's files/user-config.sh does (ucf_npmrc, ucf_npmrc_scan): the settings go in
// a marked block at the top of the file, and every other line stays, byte for
// byte, but a line of the user's that sets one of the block's keys, which would
// beat the block (npm's last line for a key wins), is taken out and reported.
//
// The file is read as npm's ini reader reads it (MEASURED by v2 with `npm config
// get` on npm 6.14 to 12.2): a line ends at a newline or a carriage return; keys
// after a [section] nest under it; a key may be quoted, followed by a comment,
// spelled key[], surrounded by Unicode spaces, or hold ${VAR}. Lines this cannot
// judge stay, with a note.
//
// Where v2 keeps a line npm does read one of the block's keys from, Merge takes
// it out and reports it (npmview.go; S3C1-1, S3C1-6): a dotted key whose value
// is null or an object (allow-git.x=null); a [section] named after a dotted
// key of the block's ([allow-git.x], with any of JavaScript's whitespace after
// the ]) or after a key the block sets false ([fund]), with the lines under
// it; a quoted key JSON.parse makes one of them; and, failing closed, a key holding
// ${VAR} that npm may expand to one of them. This departs from v2 on purpose
// (v2 keeps these lines, a v2 defect: npm then reads the user's value) and is
// a DECISION FOR ERIC, as it takes out lines v2 keeps. Any spelling npm reads
// as (or may expand to) top-level "before" is kept and carries the "before"
// unsure note when the block sets min-release-age (S3C1R2-1; whether to remove
// "before" lines instead, and how to treat npm 12's ignore-extension, are
// DECISIONS FOR ERIC). tests/npmini holds Merge's output to what npm 10, 11
// and 12 themselves read.
//
// The block carries a checksum of its own lines, so an intact block (v2's or
// v3's, the same bytes) is recognised and replaced, and a block someone edited
// is read line by line like the user's text. A file an earlier version wrote
// whole (with "; Managed by ansible-supply-chain-security" or "; Managed by
// supply-chain-harden action") gives up its own lines too.
//
// Pure: bytes in, bytes out. A note names one of the block's keys and a line
// number, never a value from the file; so does an error.
package npmrc

import (
	"bytes"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

const (
	bom = "\xef\xbb\xbf"
	// BeginPrefix opens the block's first line; End is its last line.
	BeginPrefix = "; >>> supply-chain-hardening: "
	End         = "; <<< supply-chain-hardening"
	header      = "; These lines are rewritten on every run. Your own settings go below them."
	managedBy   = "; Managed by "
	// The first lines of the files that an earlier version wrote whole.
	roleHeader   = managedBy + "ansible-supply-chain-security"
	actionHeader = managedBy + "supply-chain-harden action"
)

// Result is a merge's outcome.
type Result struct {
	// Content is the new file: an optional byte-order mark (kept from the old
	// file), the block, then the lines that stay.
	Content []byte
	// BlockLen is the length of the byte-order mark and the block at the top
	// of Content.
	BlockLen int
	// Notes are v2's, in order and each once: "removed <key>" (a line of the
	// user's for that key was taken out), "stricter min-release-age" (a
	// user's longer window stays and beats the block's), and "unsure line <n>,
	// ..." (a line that stays and may set or defeat one of the block's keys);
	// v3 adds KeptScriptBlock and NowApproves.
	Notes []string
	// Removed are the keys of the "removed" notes.
	Removed []string
	// Copy: a line of the user's was taken out (one of Removed's, or a line
	// too deep to read), so the caller keeps a 0600 copy of the old file
	// before writing Content.
	Copy bool
	// Unchanged: the file exists and is already Content.
	Unchanged bool
}

var (
	errNUL     = errors.New("holds NUL bytes (UTF-16?), which npm does not read either")
	errMarker  = errors.New("no marker line in the new npmrc settings")
	errOpenEnd = errors.New("a block that was skipped as intact runs to the end of the file")
	// ucf_npmrc's sed: a begin line with a checksum, and its capture.
	beginSumRe = regexp.MustCompile(`^; >>> supply-chain-hardening: Managed by [a-z -]*; self-check ([a-z0-9]*:[0-9a-f-]*)$`)
)

// wholeRe is the first line of a file that an earlier version wrote whole. It
// signed npm's global config there (2.2.0, user-config.sh ucf_sign).
var wholeRe = regexp.MustCompile(`(?m)^(?:(` + roleHeader + `)|` + actionHeader + `)(?:; self-check [a-z0-9]+:[0-9a-f-]+)?$`)

// wroteWhole says who wrote the file s whole: "role", "action", or "".
func wroteWhole(s string) string {
	m := wholeRe.FindStringSubmatch(s)
	switch {
	case m == nil:
		return ""
	case m[1] != "":
		return "role"
	}
	return "action"
}

// Options controls v3 merge hardening beyond v2's ucf_npmrc parity. The zero
// value reproduces v2 parity for Merge and its golden corpus.
type Options struct {
	// RemoveBefore removes every spelling npm resolves to (or may expand to)
	// top-level "before" (including before=null, [before] sections, dynamic
	// keys and cascades) when the block sets min-release-age, recording
	// "removed before" and setting Copy=true for a 0600 backup first.
	// DECISION FOR ERIC (checkpoint 2 item 25): v2 leaves before lines in
	// place, which overrides min-release-age on npm 11 and 12.
	RemoveBefore bool
	// WarnWildcardExclude appends a warning note (line number only, never the
	// pattern text; rule 1.9) for kept min-release-age-exclude lines holding
	// a "*" wildcard glob (checkpoint 2 item 27).
	WarnWildcardExclude bool
	// KeepOwnScriptBlock keeps a line of the user's with which npm runs no
	// install script at all, whatever the block says now: the block can leave
	// the scripts to a project's approvals, at this apply or at a later one
	// (decision 83). It adds the notes KeptScriptBlock and NowApproves.
	KeepOwnScriptBlock bool
	// readBlocks judges the lines of a block too, whatever its self-check says.
	readBlocks bool
}

// Merge merges settings (the npmrc settings v2 renders from templates/npmrc.j2:
// a "; Managed by <who>" line, comments and key=value lines) into existing, the
// file as it is; exists is false when there is none.
func Merge(existing []byte, exists bool, settings []byte) (Result, error) {
	return MergeWithOptions(existing, exists, settings, Options{})
}

// MergeWithOptions merges settings into existing with explicit v3 options.
func MergeWithOptions(existing []byte, exists bool, settings []byte, opts Options) (Result, error) {
	if bytes.IndexByte(existing, 0) >= 0 {
		return Result{}, errNUL
	}
	if bytes.IndexByte(settings, 0) >= 0 {
		return Result{}, errors.New("the settings hold a NUL byte")
	}
	// want=$(cat): the settings without their trailing newlines.
	want := strings.TrimRight(string(settings), "\n")
	first, rest, hasNL := strings.Cut(want, "\n")
	who, ok := strings.CutPrefix(first, managedBy)
	if !ok || who == "" {
		return Result{}, errMarker
	}
	// The marker line gives way to the header (${want#*"$nl"}, which leaves a
	// one-line want whole).
	if hasNL {
		want = header + "\n" + rest
	} else {
		want = header + "\n" + want
	}

	cur, bomText := string(existing), ""
	intact, old := false, ""
	if exists {
		if strings.HasPrefix(cur, bom) {
			bomText, cur = bom, cur[len(bom):]
		}
		intact = !opts.readBlocks && blockIntact(cur)
		// The file an earlier version wrote whole, carriage returns ignored.
		if s := strings.ReplaceAll(cur, "\r", ""); !opts.readBlocks && !strings.Contains("\n"+s, "\n"+BeginPrefix) {
			old = wroteWhole(s)
		}
	}
	notes, keep, cut, err := scan(cur, want, intact, old, opts)
	if err != nil {
		return Result{}, err
	}
	block := bomText + BeginPrefix + "Managed by " + who + "; self-check " + selfcheck.Sum("sha256", []byte(want+"\n")) + "\n" +
		want + "\n" + End + "\n"
	content := []byte(block + keep)
	if opts.WarnWildcardExclude {
		for _, ln := range WildcardExcludeLines(content) {
			notes = append(notes, "warning: line "+strconv.Itoa(ln)+", min-release-age-exclude contains a wildcard glob, which can weaken or disable the release-age gate")
		}
	}
	r := Result{Content: content, BlockLen: len(block), Notes: capLineNotes(notes)}
	for _, n := range notes {
		if k, ok := strings.CutPrefix(n, "removed "); ok {
			r.Removed = append(r.Removed, k)
		}
	}
	r.Copy = len(r.Removed) > 0 || cut
	if opts.KeepOwnScriptBlock && StopsBlocking(existing, r.Content) {
		r.Notes = append(r.Notes, NowApproves)
	}
	r.Unchanged = exists && string(r.Content) == bomText+cur
	return r, nil
}

// maxLineNotes bounds the notes that name a line ("unsure line N, ..." and
// "line N removed: ..."), which a file can have one of per line: past it they
// are counted, not listed, so what a run prints stays small however large the
// file (S3C2R2-3: 49 MB of notes for a 16.7 MB file). The notes that name a
// key ("removed <key>", "stricter min-release-age") are few and all kept.
const maxLineNotes = 50

func capLineNotes(notes []string) []string {
	if len(notes) <= maxLineNotes {
		return notes
	}
	out, n := make([]string, 0, maxLineNotes+16), 0
	for _, t := range notes {
		if strings.HasPrefix(t, "unsure line ") || strings.HasPrefix(t, "line ") || strings.HasPrefix(t, "warning: line ") {
			if n++; n > maxLineNotes {
				continue
			}
		}
		out = append(out, t)
	}
	if n > maxLineNotes {
		out = append(out, "and "+strconv.Itoa(n-maxLineNotes)+" more lines with notes like these, not listed")
	}
	return out
}

// sedLines splits text into the lines sed reads: a last line without a newline
// is a line, and a final newline starts none.
func sedLines(s string) []string {
	if s == "" {
		return nil
	}
	ls := strings.Split(s, "\n")
	if ls[len(ls)-1] == "" {
		ls = ls[:len(ls)-1]
	}
	return ls
}

// blockIntact is ucf_npmrc's test: the first begin line with a checksum, and
// every range sed's /^; >>> .../,/^; <<< ...$/ prints, which must end with an
// end line; the lines of the ranges but their first and last must give that
// checksum.
func blockIntact(cur string) bool {
	lines := sedLines(cur)
	var m string
	for _, l := range lines {
		if sm := beginSumRe.FindStringSubmatch(l); sm != nil {
			m = sm[1]
			break
		}
	}
	if m == "" {
		return false
	}
	var blk []string
	in := false
	for _, l := range lines {
		switch {
		case !in && strings.HasPrefix(l, BeginPrefix):
			in = true
			blk = append(blk, l)
		case in:
			blk = append(blk, l)
			if l == End {
				in = false
			}
		}
	}
	// $(...) cuts trailing newlines: trailing empty lines of an open range go.
	for len(blk) > 0 && blk[len(blk)-1] == "" {
		blk = blk[:len(blk)-1]
	}
	if len(blk) < 2 || blk[len(blk)-1] != End {
		return false
	}
	var b strings.Builder
	for _, l := range blk[1 : len(blk)-1] {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	algo, _, _ := strings.Cut(m, ":")
	return selfcheck.Sum(algo, []byte(b.String())) == m
}

// AddedOnlyBlock reports whether MergeWithOptions produced after by only
// prepending its managed block (after any leading UTF-8 BOM) onto before, with
// every user byte preserved unchanged. When true, StripBlock(after) recovers
// before byte-for-byte without needing a backup file on disk.
func AddedOnlyBlock(before, after []byte, blockLen int) bool {
	if blockLen <= 0 || blockLen > len(after) {
		return false
	}
	beforeBOM := bytes.HasPrefix(before, []byte(bom))
	afterBOM := bytes.HasPrefix(after, []byte(bom))
	if beforeBOM != afterBOM {
		return false
	}
	body := before
	if beforeBOM {
		body = before[len(bom):]
	}
	return bytes.Equal(after[blockLen:], body)
}

// PreservesAllUserBytes reports whether after keeps every byte of before outside
// an intact managed block (either AddedOnlyBlock directly, or AddedOnlyBlock
// after stripping an existing intact managed block). Used on repeat applies of
// already-tracked files so replacing our own block (even when the user appended
// tokens via `npm login`) avoids creating duplicate 0600 secret copies while
// any dropped user line (including matching `ignore-scripts=true`) still triggers
// a backup (P2C1-1, P2C1-5).
func PreservesAllUserBytes(before, after []byte, blockLen int) bool {
	if AddedOnlyBlock(before, after, blockLen) {
		return true
	}
	stripped, ok, err := StripBlock(before)
	if err != nil || !ok {
		return false
	}
	return AddedOnlyBlock(stripped, after, blockLen)
}

// StripBlock removes an intact managed supply-chain-hardening block from
// existing, preserving any leading UTF-8 BOM and every line outside the block
// byte-for-byte. If the block is missing or its self-check checksum does not
// match, StripBlock returns removed=false without modifying anything.
func StripBlock(existing []byte) ([]byte, bool, error) {
	if bytes.IndexByte(existing, 0) >= 0 {
		return nil, false, errNUL
	}
	cur, bomText := string(existing), ""
	if strings.HasPrefix(cur, bom) {
		bomText, cur = bom, cur[len(bom):]
	}
	if !blockIntact(cur) {
		return nil, false, nil
	}
	var out strings.Builder
	out.WriteString(bomText)
	in := false
	stripped := false
	rest := cur
	for rest != "" {
		line, term := rest, ""
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line, term, rest = rest[:i], "\n", rest[i+1:]
		} else {
			rest = ""
		}
		switch {
		case !in && strings.HasPrefix(line, BeginPrefix):
			if stripped {
				return nil, false, nil
			}
			in = true
			stripped = true
		case in:
			if line == End {
				in = false
			}
		default:
			out.WriteString(line)
			out.WriteString(term)
		}
	}
	if in || !stripped {
		return nil, false, errOpenEnd
	}
	return []byte(out.String()), true, nil
}

// scanner is ucf_npmrc_scan's state, run in the C locale (bytes).
type scanner struct {
	intact       bool
	old          string          // "", "role" or "action"
	keys         string          // " k1 k2 ... ": the block's keys
	vals         map[string]bool // the block's key=value lines
	valLines     []string        // the same, in order
	body         map[string]bool // every line of the new block
	notes        []string
	noted        map[string]bool // the notes, as a set (S3C1V6-2)
	seen         string          // " k ...": keys given up once already
	n            int             // line number
	section      string          // "", "maybe" or "in"
	skip         bool            // inside the intact block
	loose        bool            // a block that was not intact began: our comments go too
	npm          npmSection
	stricter     bool // the line kept is a stricter min-release-age, or an own script block
	cut          bool // a line went that names no key (too deep to read): copy the file
	removeBefore bool // Options.RemoveBefore
	keepOwn      bool // Options.KeepOwnScriptBlock
	past         bool // the end of sch's block was seen
}

func scan(content, want string, intact bool, old string, opts Options) (notes []string, keep string, cut bool, err error) {
	s := &scanner{intact: intact, old: old, removeBefore: opts.RemoveBefore, keepOwn: opts.KeepOwnScriptBlock && !runsScripts([]byte(content)), keys: " ", vals: map[string]bool{}, body: map[string]bool{}, seen: " ", noted: map[string]bool{}}
	for _, l := range strings.Split(want, "\n") {
		s.body[l] = true
		if l == "" || l[0] == ';' || l[0] == '#' {
			continue
		}
		if k, _, ok := strings.Cut(l, "="); ok {
			s.keys += k + " "
			s.vals[l] = true
			s.valLines = append(s.valLines, l)
		}
	}
	var kept []keptSeg
	rest := content
	for rest != "" {
		s.n++
		line, end := rest, ""
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line, end, rest = rest[:i], "\n", rest[i+1:]
		} else {
			rest = ""
		}
		// npm ends a line at a carriage return too, so each part is one
		for {
			i := strings.IndexByte(line, '\r')
			if i < 0 {
				if !s.drop(line) {
					kept = append(kept, keptSeg{line: s.n, text: line, end: end})
				}
				break
			}
			seg := line[:i]
			line = line[i+1:]
			if line == "" {
				if !s.drop(seg) {
					kept = append(kept, keptSeg{line: s.n, text: seg, end: "\r" + end})
				}
				break
			}
			if !s.drop(seg) {
				kept = append(kept, keptSeg{line: s.n, text: seg, end: "\r"})
			}
		}
	}
	// Never drop to the end of the file: a block that did not end was not intact.
	if s.skip {
		return nil, "", false, errOpenEnd
	}
	kept = s.dropCascades(kept)
	var kb strings.Builder
	for _, ks := range kept {
		kb.WriteString(ks.text)
		kb.WriteString(ks.end)
	}
	return s.notes, kb.String(), s.cut, nil
}

// runsScripts: npm runs scripts with the text as it is.
func runsScripts(text []byte) bool {
	v, known := EffectiveIgnoreScripts(text)
	return known && !v
}

func cSpace(c byte) bool { return c == ' ' || (c >= '\t' && c <= '\r') }

// ours: one of the block's keys.
func (s *scanner) ours(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		if cSpace(k[i]) {
			return false
		}
	}
	return strings.Contains(s.keys, " "+k+" ")
}

// note adds a note once, in the order notes are first made. A set, not a
// scan of the notes so far: notes that name a line number are all distinct,
// so a scan made Merge quadratic in such lines (S3C1V6-2: 100,000 "before"
// lines took 91 s, 1.8 million did not finish).
func (s *scanner) note(t string) {
	if s.noted[t] {
		return
	}
	s.noted[t] = true
	s.notes = append(s.notes, t)
}

// truncNotes takes back the notes made since mark.
func (s *scanner) truncNotes(mark int) {
	for _, n := range s.notes[mark:] {
		delete(s.noted, n)
	}
	s.notes = s.notes[:mark]
}

func (s *scanner) unsure(what string) { s.unsureAt(s.n, what) }

func (s *scanner) unsureAt(line int, what string) {
	s.note("unsure line " + strconv.Itoa(line) + ", " + what)
}

// drop reports whether a line (one part of it, between carriage returns)
// does not stay: because it is this project's, or because it is the user's and
// sets one of the block's keys. v2's rules decide first (dropV2); then a line
// they keep goes when npm, reading it as npm does (view), sets one of the
// block's keys from it, or may from its environment (S3C1-1, S3C1-6: v2 keeps
// such lines, a v2 defect). A stricter min-release-age stays, as in v2.
func (s *scanner) drop(seg string) bool {
	if strings.HasPrefix(seg, BeginPrefix) || seg == End || s.skip {
		return s.dropV2(seg)
	}
	nv := s.view(seg, &s.npm)
	if nv.deep || nv.underDeep {
		// Too deep to read (S3C1V6-1): a key, a value under a key that is
		// not plain, or a [section] header with the lines under it. It goes,
		// fail-closed, after the 0600 copy, with one note naming the line and
		// none naming a key: which key it sets, if any, is not known
		// (S3C2R2-5). DECISION FOR ERIC: v2 keeps any line that sets none of
		// the block's keys, and some of these may set none; keeping one
		// instead would leave a line sch cannot judge, and keeping a section
		// header alone made npm read the lines under it.
		s.cut = true
		if nv.deep {
			t := "line " + strconv.Itoa(s.n) + " removed: it nests arrays or objects more than " +
				strconv.Itoa(maxJSONDepth) + " levels deep, which sch does not read"
			if nv.kind == lineSection {
				t += "; the lines under it, to the next [section], went with it"
			}
			s.note(t)
		}
		return true
	}
	if nv.inSection && len(nv.targets) > 0 {
		// Inside a removed [section]: npm nests this line under that section,
		// so dropV2 must not parse it as a top-level key (S3C1R5-1).
		for _, k := range nv.targets {
			s.note("removed " + k)
			if nv.dyn {
				s.note("line " + strconv.Itoa(s.n) + " removed: npm expands its key from the environment when it runs, and it may be " + k)
			}
		}
		return true
	}
	mark := len(s.notes)
	prevSection := s.section
	s.stricter = false
	if d := s.dropV2(seg); d || len(nv.targets) == 0 || s.stricter {
		if !d && nv.before && s.ours("min-release-age") {
			s.unsure("before, which npm uses instead of min-release-age")
		}
		return d
	}
	// what v2 said about the line ("unsure ...") and any section state it
	// entered on this removed line give way to the removal (S3C1R4-2)
	s.truncNotes(mark)
	s.section = prevSection
	for _, k := range nv.targets {
		s.note("removed " + k)
		if nv.dyn {
			s.note("line " + strconv.Itoa(s.n) + " removed: npm expands its key from the environment when it runs, and it may be " + k)
		}
	}
	return true
}

// dropV2 is ucf_npmrc_scan's verdict on a line.
func (s *scanner) dropV2(seg string) bool {
	if strings.HasPrefix(seg, BeginPrefix) {
		if s.intact {
			s.skip = true
		} else {
			s.loose = true
		}
		return true
	}
	if seg == End {
		s.skip, s.past = false, true
		return true
	}
	if s.skip {
		return true
	}
	t := jsTrim(seg)
	if t == "" {
		return false
	}
	if t[0] == ';' || t[0] == '#' {
		if s.old == "" && !s.loose {
			return false
		}
		if wroteWhole(seg) != "" {
			return true
		}
		if s.body[seg] {
			return true
		}
		return selfcheck.OurLine([]byte(seg))
	}
	// A [section]. With a space after the ] it is one for npm 10 and later
	// and a key for npm 8 and earlier (MEASURED by v2), so keys after it may
	// be top-level.
	sec := seg
	for sec != "" && cSpace(sec[len(sec)-1]) {
		sec = sec[:len(sec)-1]
	}
	if len(sec) >= 2 && sec[0] == '[' && sec[len(sec)-1] == ']' {
		g := sec[1 : len(sec)-1]
		if !strings.Contains(g, "]") {
			if sec == seg {
				s.section = "in"
			} else if s.section != "in" {
				s.section = "maybe"
			}
			if u, ok := unsafe(g); ok {
				if k, _, _ := strings.Cut(u, "."); s.ours(k) {
					s.unsure("a [section] named after " + k)
				}
			}
			return false
		}
	}
	if s.section == "in" {
		return false
	}
	var k, v string
	switch {
	case strings.HasPrefix(seg, "="):
		return false
	case strings.Contains(seg, "="):
		k, v, _ = strings.Cut(seg, "=")
	default:
		k, v = seg, "true"
	}
	k, ok := unsafe(k)
	if !ok {
		s.unsure("a quoted key with an escape in it")
		return false
	}
	arr := "0"
	if len(k) >= 3 && strings.HasSuffix(k, "[]") {
		arr, k = "1", k[:len(k)-2]
	}
	if i := strings.Index(k, "${"); i >= 0 && strings.Contains(k[i+2:], "}") {
		s.varKey(k)
		return false
	}
	if k == "before" && s.ours("min-release-age") {
		if s.removeBefore {
			s.note("removed before")
			return true
		}
		s.unsure("before, which npm uses instead of min-release-age")
		return false
	}
	if u, ok := unsafe(v); ok {
		v = u
	}
	if !s.ours(k) {
		// In a file an older version wrote whole, a key this run leaves out
		// (npm 11.2 to 11.9 warn about one they do not know).
		switch matchFirst(s.old+":"+arr+":"+k+"="+v,
			[]string{":*", "*:0:min-release-age=", "*:0:min-release-age=*[!0-9]*"},
			[]string{"*:0:min-release-age=*", "*:0:allow-git=none"}) {
		case 0, -1:
			return false
		}
		if strings.Contains(s.seen, " "+k+" ") {
			return false
		}
		s.seen += k + " "
		return true
	}
	if arr == "0" {
		if s.keepOwn && k == scriptKey && s.old == "" && (s.past || !s.loose) && readsTrue(v) {
			if s.vals[noScriptBlock] {
				s.note(KeptScriptBlock)
			}
			s.stricter = true
			return false
		}
		// the same setting the block has: nothing of the user's is lost
		if s.vals[k+"="+v] {
			s.seen += k + " "
			return true
		}
		// a file an older version wrote whole: its own line for each key
		if s.old != "" && !strings.Contains(s.seen, " "+k+" ") {
			s.seen += k + " "
			switch matchFirst(s.old+":"+k+"="+v,
				[]string{"*:min-release-age=", "*:min-release-age=*[!0-9]*"},
				[]string{"*:min-release-age=*", "*:allow-git=none"},
				[]string{"*:allow-git=*"},
				[]string{"role:*=true", "role:*=false",
					"action:ignore-scripts=true", "action:audit=true", "action:save-exact=true",
					"action:fund=false", "action:update-notifier=false"}) {
			case 1, 3:
				return true
			}
		}
		// a longer window of the user's own: it wins over the block's, and may
		if k == "min-release-age" {
			t := s.blockValue("min-release-age")
			if matchFirst(v+":"+t, []string{"0*", "*[!0-9:]*", ":*", "*:", "?????????*:*"}) == -1 {
				vn, _ := strconv.Atoi(v)
				tn, _ := strconv.Atoi(t)
				if vn > tn {
					s.note("stricter min-release-age")
					s.stricter = true
					return false
				}
			}
		}
	}
	s.note("removed " + k)
	return true
}

// blockValue is ${vals#*"${nl}<key>="} up to the next newline: the value of
// the block's first line for a key, "" when it has none.
func (s *scanner) blockValue(key string) string {
	for _, l := range s.valLines {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return v
		}
	}
	return ""
}

const (
	scriptKey     = "ignore-scripts"
	noScriptBlock = scriptKey + "=false"
	// KeptScriptBlock is the note on an own block of every script that stays.
	KeptScriptBlock = "your own ignore-scripts stays, so npm runs no install script, not even one that a project approves"
	// NowApproves is the note on a file that blocked them all and now does not.
	NowApproves = "npm now runs the install scripts that a project approves. To block those too, add ignore-scripts=true below sch's lines"
)

// readsTrue: npm reads the value of a yes-or-no setting as yes (nopt: a number
// but 0, and each word but false and null; MEASURED, npm 12.2.3). A ${VAR} is
// not known.
func readsTrue(v string) bool {
	if v = jsTrim(v); v == "false" || v == "null" || strings.Contains(v, "${") {
		return false
	}
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		return f != 0
	}
	n, err := strconv.ParseInt(v, 0, 64)
	return err != nil || n != 0
}

// varKey: a key with ${VAR} in it, which npm expands. Kept; noted when what it
// can expand to (a glob of it) is one of the block's keys.
func (s *scanner) varKey(k string) {
	var g, d strings.Builder
	t := k
	for {
		i := strings.Index(t, "${")
		if i < 0 || !strings.Contains(t[i+2:], "}") {
			break
		}
		g.WriteString(t[:i] + "*")
		d.WriteString(t[:i])
		t = t[i+2:]
		t = t[strings.IndexByte(t, '}')+1:]
		d.WriteString("${...}")
	}
	g.WriteString(t)
	d.WriteString(t)
	pat := g.String()
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if !(c >= 'a' && c <= 'z') && c != '*' && c != '-' {
			return
		}
	}
	for _, key := range strings.Fields(s.keys) {
		if glob(pat, key) {
			s.unsure("the key " + d.String())
			return
		}
	}
}

// matchFirst returns the index of the first group with a pattern matching s, as
// a shell case statement picks its arm, or -1 for none.
func matchFirst(s string, groups ...[]string) int {
	for i, g := range groups {
		for _, p := range g {
			if glob(p, s) {
				return i
			}
		}
	}
	return -1
}

// glob is a shell pattern match on bytes (the C locale): *, ?, and bracket
// expressions with ranges and ! for negation. A '[' with no ']' after it, or
// "[]", is a literal '['.
//
// Every element but * matches exactly one byte, so one backtrack point is
// enough: on a mismatch, the last * takes one more byte and matching goes on
// from there. Where each '[' ends is found once (closeAt), not at every visit
// (review 2d-cleanup-1, CLN1-4: a run of '[' with no ']' made it cubic), so
// the whole match is O(len(p)*len(s)). The recursive form it replaces tried
// every split for every *, and took time exponential in the number of *s: a
// key of 30 *s and a ${...} in a user's npmrc hung the merge (fuzz,
// FuzzMergeRemoveBefore, 2026-12-10).
func glob(p, s string) bool {
	px, sx := 0, 0
	starPx, starSx := -1, 0 // the last *, and where its match ends
	var closeAt []int       // closeAt[i]: the first ']' at or after i, or len(p); made at the first '['
	for px < len(p) || sx < len(s) {
		if px < len(p) {
			switch c := p[px]; c {
			case '*':
				starPx, starSx = px, sx
				px++
				continue
			case '?':
				if sx < len(s) {
					px++
					sx++
					continue
				}
			case '[':
				if closeAt == nil {
					closeAt = make([]int, len(p)+1)
					closeAt[len(p)] = len(p)
					for i := len(p) - 1; i >= 0; i-- {
						if closeAt[i] = closeAt[i+1]; p[i] == ']' {
							closeAt[i] = i
						}
					}
				}
				if j := closeAt[px+1] - (px + 1); j > 0 && px+1+j < len(p) {
					if sx < len(s) && inBracket(p[px+1:px+1+j], s[sx]) {
						px += 2 + j
						sx++
						continue
					}
					break
				}
				if sx < len(s) && s[sx] == c {
					px++
					sx++
					continue
				}
			default:
				if sx < len(s) && s[sx] == c {
					px++
					sx++
					continue
				}
			}
		}
		// Mismatch: let the last * take one more byte, if there is one.
		if starPx < 0 || starSx >= len(s) {
			return false
		}
		starSx++
		px, sx = starPx+1, starSx
	}
	return true
}

// inBracket reports whether b is in a bracket expression's set (what is
// between '[' and ']'): ranges a-z, and a leading ! negates. A set of just
// "!" matches any byte.
func inBracket(set string, b byte) bool {
	neg := false
	if set[0] == '!' {
		set, neg = set[1:], true
	}
	in := false
	for i := 0; i < len(set); i++ {
		if i+2 < len(set) && set[i+1] == '-' {
			if b >= set[i] && b <= set[i+2] {
				in = true
			}
			i += 2
		} else if b == set[i] {
			in = true
		}
	}
	return in != neg
}

// jsTrim is ucf_trim: JavaScript's String.prototype.trim(), on bytes. It cuts
// the C locale's spaces and the UTF-8 forms of U+00A0, U+FEFF, U+1680,
// U+2000-200A, U+2028, U+2029, U+202F, U+205F and U+3000, from both ends.
func jsTrim(s string) string {
	for {
		p := s
		if n := jsSpaceLen(s, true); n > 0 {
			s = s[n:]
		}
		if n := jsSpaceLen(s, false); n > 0 {
			s = s[:len(s)-n]
		}
		if s == p {
			return s
		}
	}
}

var jsSpaces3 = []string{"\xef\xbb\xbf", "\xe1\x9a\x80", "\xe2\x81\x9f", "\xe3\x80\x80"}

// jsSpaceLen is the length of the space at the start (or end) of s, 0 for none.
func jsSpaceLen(s string, start bool) int {
	at := func(n int) string {
		if len(s) < n {
			return ""
		}
		if start {
			return s[:n]
		}
		return s[len(s)-n:]
	}
	if c := at(1); c != "" && cSpace(c[0]) {
		return 1
	}
	if at(2) == "\xc2\xa0" {
		return 2
	}
	c3 := at(3)
	for _, z := range jsSpaces3 {
		if c3 == z {
			return 3
		}
	}
	if len(c3) == 3 && c3[0] == 0xe2 && c3[1] == 0x80 &&
		((c3[2] >= 0x80 && c3[2] <= 0x8a) || c3[2] == 0xa8 || c3[2] == 0xa9 || c3[2] == 0xaf) {
		return 3
	}
	return 0
}

// unsafe is ucf_unsafe, npm's ini unsafe() as v2 reads it: trimmed; a
// single-quoted text is its inside (then read again if that is double-quoted);
// a double-quoted one is its inside unless that holds a quote; any other is cut
// at the first ; or # and trimmed. ok is false for a double-quoted text with a
// backslash in it, which only a JSON parser can read.
func unsafe(x string) (string, bool) {
	s := jsTrim(x)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		s = s[1 : len(s)-1]
		t := jsTrim(s)
		if !(len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"') {
			return s, true
		}
		s = t
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		t := s[1 : len(s)-1]
		switch {
		case strings.Contains(t, `\`):
			return "", false
		case strings.Contains(t, `"`):
			return s, true
		}
		return t, true
	}
	if i := strings.IndexAny(s, ";#"); i >= 0 {
		s = s[:i]
	}
	return jsTrim(s), true
}
