//go:build linux || darwin || windows

package projectscan

import "strings"

// These are the only characters whose full Unicode case folding is ASCII.
// ToLower leaves them alone (the Kelvin sign and the capital sharp s excepted).
var foldASCII = map[rune]string{
	0x17f: "s", 0xdf: "ss", 0x1e9e: "ss", 0x212a: "k", 0xfb00: "ff", 0xfb01: "fi",
	0xfb02: "fl", 0xfb03: "ffi", 0xfb04: "ffl", 0xfb05: "st", 0xfb06: "st",
}

// ignorable code points have no width. ext4 casefold and HFS+ skip them when
// they compare names, and editors do not draw them.
func ignorable(r rune) bool {
	return r == 0xad || r == 0x34f || r == 0x61c || r == 0x115f || r == 0x1160 || r == 0x17b4 || r == 0x17b5 ||
		r >= 0x180b && r <= 0x180f || r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x206f ||
		r == 0x3164 || r >= 0xfe00 && r <= 0xfe0f || r == 0xfeff || r == 0xffa0 || r >= 0xfff0 && r <= 0xfff8 ||
		r >= 0x1bca0 && r <= 0x1bca3 || r >= 0x1d173 && r <= 0x1d17a || r >= 0xe0000 && r <= 0xe0fff
}

// fold maps a name to the ASCII spelling that a case-insensitive file system
// can open it by. The result only selects files, reports keep the real name.
func fold(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if to, ok := foldASCII[r]; ok {
			b.WriteString(to)
		} else if r < 0x80 || !ignorable(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
