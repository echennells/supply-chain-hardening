// Package envfile writes this project's block into a file another program
// reads line by line, keeping every other line of the host's as it was.
//
// Environment is /etc/environment, as v2's tasks/shell_env.yml writes it with
// ansible.builtin.blockinfile: the block between two marker lines, replaced in
// place when both are there, added at the end when neither is. Zshenv is
// macOS's /etc/zshenv (decision 33): sch's own markers, and a new block goes
// first in the file, so that no line of the host's runs before it (zsh runs
// the file line by line, and a line above the block could end the file, as
// return or exit do, or change what export means, as an alias does).
//
// Both refuse what blockinfile would handle in a way a reader may not agree
// on, or that would leave two blocks: a control character or a line break
// other than \n, bytes that are not UTF-8, a marker that is half there,
// doubled, out of order or not exactly the marker (any line that names
// SUPPLY CHAIN HARDENING, the other format's markers included). Zshenv also
// refuses a block that is not only comments, blank lines and
// export NAME='value' lines, so nothing in it expands, globs or continues
// onto the next line. A refusal names no value from the file.
//
// Pure: bytes in, bytes out.
package envfile

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"
)

// Marker is blockinfile's marker (tasks/shell_env.yml); {mark} is BEGIN or END.
const Marker = "# {mark} SUPPLY CHAIN HARDENING (managed by ansible)"

// ZshenvMarker is the marker of sch's block in /etc/zshenv.
const ZshenvMarker = "# {mark} SUPPLY CHAIN HARDENING (managed by sch)"

// a line that mentions the block but is not exactly a marker
var lookalike = []byte("SUPPLY CHAIN HARDENING")

// Format is one file's block: its markers, and where a new block goes.
type Format struct {
	begin, end string
	top        bool // a new block goes first in the file, not last
	exports    bool // the block may hold only comments, blank lines and export NAME='value'
}

func format(marker string, top, exports bool) Format {
	return Format{
		begin:   strings.Replace(marker, "{mark}", "BEGIN", 1) + "\n",
		end:     strings.Replace(marker, "{mark}", "END", 1) + "\n",
		top:     top,
		exports: exports,
	}
}

var (
	// Environment is /etc/environment's block (v2's blockinfile).
	Environment = format(Marker, false, false)
	// Zshenv is /etc/zshenv's block (macOS, decision 33).
	Zshenv = format(ZshenvMarker, true, true)
)

// Top reports whether a new block goes first in the file. Apply then adds
// nothing to the host's bytes (no line break before the block), so Remove
// never has one to take away.
func (f Format) Top() bool { return f.top }

// Apply is Environment.Apply.
func Apply(existing []byte, exists bool, block []byte) ([]byte, error) {
	return Environment.Apply(existing, exists, block)
}

// Remove is Environment.Remove.
func Remove(existing []byte, trimAddedNL bool) ([]byte, bool, error) {
	return Environment.Remove(existing, trimAddedNL)
}

// Apply returns the file with block in it. existing is the file as it is;
// exists is false when there is none. block is the lines to put between the
// markers (for /etc/environment, sch_environment_pairs without the empty ones,
// joined by \n); a final newline is added when it has none.
func (f Format) Apply(existing []byte, exists bool, block []byte) ([]byte, error) {
	if err := f.checkBlock(block); err != nil {
		return nil, err
	}
	if !exists {
		existing = nil
	}
	if err := checkText(existing, "the file"); err != nil {
		return nil, err
	}
	// blockinfile's lines: split after each \n (the only break left).
	lines := splitKeep(existing)
	n0, n1, err := f.markers(lines)
	if err != nil {
		return nil, err
	}
	at := len(lines)
	if f.top {
		at = 0
	}
	if n0 >= 0 {
		lines = append(lines[:n0:n0], lines[n1+1:]...)
		at = n0
	}
	// a line break before the block
	if at > 0 && !strings.HasSuffix(lines[at-1], "\n") {
		lines[at-1] += "\n"
	}
	b := string(block)
	if !strings.HasSuffix(b, "\n") {
		b += "\n"
	}
	var out strings.Builder
	for _, l := range lines[:at] {
		out.WriteString(l)
	}
	out.WriteString(f.begin + b + f.end)
	for _, l := range lines[at:] {
		out.WriteString(l)
	}
	return []byte(out.String()), nil
}

// Remove strips this project's marked block from existing, leaving every other
// line byte-for-byte intact. When trimAddedNL is true and the block stood at
// the end of the file after a line to which Apply appended a trailing newline,
// that single newline is removed so the original file without trailing newline
// round-trips byte-for-byte. Returns removed=false if neither marker is present.
func (f Format) Remove(existing []byte, trimAddedNL bool) ([]byte, bool, error) {
	if err := checkText(existing, "the file"); err != nil {
		return nil, false, err
	}
	lines := splitKeep(existing)
	n0, n1, err := f.markers(lines)
	if err != nil {
		return nil, false, err
	}
	if n0 < 0 {
		return existing, false, nil
	}
	kept := make([]string, 0, len(lines)-(n1-n0+1))
	kept = append(kept, lines[:n0]...)
	kept = append(kept, lines[n1+1:]...)
	if trimAddedNL && n0 > 0 && len(kept) == n0 {
		kept[n0-1] = strings.TrimSuffix(kept[n0-1], "\n")
	}
	var out strings.Builder
	for _, l := range kept {
		out.WriteString(l)
	}
	return []byte(out.String()), true, nil
}

// Block returns the lines between the markers (nil, false when the file has
// no block), refusing what Remove refuses.
func (f Format) Block(existing []byte) ([]byte, bool, error) {
	if err := checkText(existing, "the file"); err != nil {
		return nil, false, err
	}
	lines := splitKeep(existing)
	n0, n1, err := f.markers(lines)
	if err != nil || n0 < 0 {
		return nil, false, err
	}
	return []byte(strings.Join(lines[n0+1:n1], "")), true, nil
}

// markers finds the block's two marker lines: -1, -1 when neither is there.
func (f Format) markers(lines []string) (int, int, error) {
	n0, n1 := -1, -1
	for i, l := range lines {
		switch {
		case l == f.begin:
			if n0 >= 0 {
				return 0, 0, errors.New("the file has two begin markers")
			}
			n0 = i
		case l == f.end:
			if n1 >= 0 {
				return 0, 0, errors.New("the file has two end markers")
			}
			n1 = i
		case bytes.Contains([]byte(l), lookalike):
			return 0, 0, errors.New("a line of the file looks like a marker of the block but is not one")
		}
	}
	switch {
	case n0 < 0 && n1 < 0:
	case n0 < 0 || n1 < 0:
		return 0, 0, errors.New("the file has one marker of the block without the other")
	case n1 < n0:
		return 0, 0, errors.New("the file's end marker comes before its begin marker")
	}
	return n0, n1, nil
}

func splitKeep(b []byte) []string {
	var out []string
	s := string(b)
	for s != "" {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i+1])
		s = s[i+1:]
	}
	return out
}

// checkText refuses bytes that are not UTF-8, any control character but tab
// and \n, DEL, and the Unicode line breaks Python's splitlines() honours
// (U+0085, U+2028, U+2029).
func checkText(b []byte, what string) error {
	if !utf8.Valid(b) {
		return errors.New(what + " is not UTF-8")
	}
	for _, r := range string(b) {
		if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return errors.New(what + " holds a control character or a line break other than \\n")
		}
	}
	return nil
}

func (f Format) checkBlock(block []byte) error {
	if len(bytes.TrimSpace(block)) == 0 {
		return errors.New("the block is empty")
	}
	if err := checkText(block, "the block"); err != nil {
		return err
	}
	if bytes.Contains(block, lookalike) {
		return errors.New("the block holds a marker")
	}
	if f.exports {
		for _, l := range strings.Split(strings.TrimSuffix(string(block), "\n"), "\n") {
			if !PlainExport(l) {
				return errors.New("a line of the block is not a comment, a blank line or export NAME='value'")
			}
		}
	}
	return nil
}

// PlainExport reports whether line is one zsh runs exactly as written: blank,
// a comment, or export NAME='value' with a value that holds no ' (inside
// single quotes zsh expands nothing, and with no quote inside, the line ends
// where it seems to). A comment is a line that starts with # and holds no
// quote, backslash, $ or backquote, so it could not open a quote or carry on
// to the next line even where # did not start a comment.
func PlainExport(line string) bool {
	if line == "" {
		return true
	}
	if strings.HasPrefix(line, "#") {
		return !strings.ContainsAny(line, "'\"`$\\")
	}
	rest, ok := strings.CutPrefix(line, "export ")
	if !ok {
		return false
	}
	name, val, ok := strings.Cut(rest, "=")
	if !ok || !isName(name) || len(val) < 2 || val[0] != '\'' || val[len(val)-1] != '\'' {
		return false
	}
	return !strings.Contains(val[1:len(val)-1], "'")
}

func isName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}
