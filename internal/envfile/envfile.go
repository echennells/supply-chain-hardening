// Package envfile writes this project's block into /etc/environment as v2's
// tasks/shell_env.yml does with ansible.builtin.blockinfile: the block between
// two marker lines, replaced in place when both are there, added at the end
// when neither is, and every other line of the host's kept as it was.
//
// It refuses what blockinfile would handle in a way /etc/environment's two
// readers (pam_env and systemd's environment.d parser) may not agree on, or
// that would leave two blocks: a control character or a line break other than
// \n, bytes that are not UTF-8, a marker that is half there, doubled, out of
// order or not exactly the marker. A refusal names no value from the file.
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

var (
	begin = strings.Replace(Marker, "{mark}", "BEGIN", 1) + "\n"
	end   = strings.Replace(Marker, "{mark}", "END", 1) + "\n"
	// a line that mentions the block but is not exactly a marker
	lookalike = []byte("SUPPLY CHAIN HARDENING")
)

// Apply returns /etc/environment with block in it. existing is the file as it
// is; exists is false when there is none. block is the lines to put between
// the markers (sch_environment_pairs without the empty ones, joined by \n);
// a final newline is added when it has none.
func Apply(existing []byte, exists bool, block []byte) ([]byte, error) {
	if err := checkBlock(block); err != nil {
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
	n0, n1 := -1, -1
	for i, l := range lines {
		switch {
		case l == begin:
			if n0 >= 0 {
				return nil, errors.New("the file has two begin markers")
			}
			n0 = i
		case l == end:
			if n1 >= 0 {
				return nil, errors.New("the file has two end markers")
			}
			n1 = i
		case bytes.Contains([]byte(l), lookalike):
			return nil, errors.New("a line of the file looks like a marker of the block but is not one")
		}
	}
	at := len(lines)
	switch {
	case n0 < 0 && n1 < 0:
	case n0 < 0 || n1 < 0:
		return nil, errors.New("the file has one marker of the block without the other")
	case n1 < n0:
		return nil, errors.New("the file's end marker comes before its begin marker")
	default:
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
	out.WriteString(begin + b + end)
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
func Remove(existing []byte, trimAddedNL bool) ([]byte, bool, error) {
	if err := checkText(existing, "the file"); err != nil {
		return nil, false, err
	}
	lines := splitKeep(existing)
	n0, n1 := -1, -1
	for i, l := range lines {
		switch {
		case l == begin:
			if n0 >= 0 {
				return nil, false, errors.New("the file has two begin markers")
			}
			n0 = i
		case l == end:
			if n1 >= 0 {
				return nil, false, errors.New("the file has two end markers")
			}
			n1 = i
		case bytes.Contains([]byte(l), lookalike):
			return nil, false, errors.New("a line of the file looks like a marker of the block but is not one")
		}
	}
	switch {
	case n0 < 0 && n1 < 0:
		return existing, false, nil
	case n0 < 0 || n1 < 0:
		return nil, false, errors.New("the file has one marker of the block without the other")
	case n1 < n0:
		return nil, false, errors.New("the file's end marker comes before its begin marker")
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

func checkBlock(block []byte) error {
	if len(bytes.TrimSpace(block)) == 0 {
		return errors.New("the block is empty")
	}
	if err := checkText(block, "the block"); err != nil {
		return err
	}
	if bytes.Contains(block, lookalike) {
		return errors.New("the block holds a marker")
	}
	return nil
}
