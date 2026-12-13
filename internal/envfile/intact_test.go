package envfile

import "testing"

// ZSH2-4: Intact tells whether a file still holds sch's block as it writes
// it, whatever its other lines hold: root and verify say then that an
// earlier apply's block is in force in a file they no longer take. Apply and
// Block still refuse every one of these files (CONTROL).
func TestZSH2_4Intact(t *testing.T) {
	blk := zbegin + zblock + zend
	for _, tc := range []struct {
		name, file string
		want       bool
	}{
		{"the block alone", blk, true},
		{"host lines around it", "# host\n" + blk + "export A=1\n", true},
		{"a CR after it", blk + "# a\r\n", true},
		{"a look-alike after it", blk + "# see SUPPLY CHAIN HARDENING docs\n", true},
		{"latin-1 above it", "# caf\xe9\n" + blk, true},
		{"no block", "export A=1\r\n", false},
		{"a CR in it", zbegin + "# a\r\n" + zblock + zend, false},
		{"a look-alike in it", zbegin + zblock + "# SUPPLY CHAIN HARDENING\n" + zend, false},
		{"a line it does not take", zbegin + zblock + "export A=1\n" + zend, false},
		{"empty", zbegin + zend, false},
		{"only a comment", zbegin + "# c\n" + zend + "\r\n", false},
		{"two begin markers", zbegin + blk + "\r", false},
		{"end before begin", zend + zblock + zbegin, false},
		{"begin only", zbegin + zblock + "\r\n", false},
		{"a marker with a trailing space", zbegin[:len(zbegin)-1] + " \n" + zblock + zend, false},
		{"v2's markers", "# BEGIN SUPPLY CHAIN HARDENING (managed by ansible)\n" + zblock + "# END SUPPLY CHAIN HARDENING (managed by ansible)\n", false},
	} {
		if got := Zshenv.Intact([]byte(tc.file)); got != tc.want {
			t.Errorf("%s: Intact %v, want %v", tc.name, got, tc.want)
		}
		if _, _, err := Zshenv.Block([]byte(tc.file)); tc.want && tc.name != "the block alone" && tc.name != "host lines around it" && err == nil {
			t.Errorf("CONTROL: %s: Block takes it", tc.name)
		}
	}
}
