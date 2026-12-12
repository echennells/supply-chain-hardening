package envfile

import (
	"bytes"
	"testing"
)

func TestRemoveRoundTripAndErrors(t *testing.T) {
	block := []byte("NPM_CONFIG_IGNORE_SCRIPTS=true\nPIP_ONLY_BINARY=:all:\n")
	for _, tc := range []struct {
		name     string
		existing []byte
		exists   bool
	}{
		{"absent", nil, false},
		{"empty", []byte(""), true},
		{"with-trailing-nl", []byte("PATH=/usr/bin:/bin\nLANG=C.UTF-8\n"), true},
		{"without-trailing-nl", []byte("PATH=/usr/bin:/bin"), true},
		{"comment-only-nonl", []byte("# host env"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			applied, err := Apply(tc.existing, tc.exists, block)
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			trimNL := tc.exists && len(tc.existing) > 0 && tc.existing[len(tc.existing)-1] != '\n'
			got, removed, err := Remove(applied, trimNL)
			if err != nil || !removed {
				t.Fatalf("Remove: removed=%v err=%v", removed, err)
			}
			if !bytes.Equal(got, tc.existing) {
				t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", got, tc.existing)
			}
			// Idempotent when markers absent.
			got2, removed2, err := Remove(got, false)
			if err != nil || removed2 || !bytes.Equal(got2, tc.existing) {
				t.Fatalf("second Remove: removed=%v err=%v got=%q", removed2, err, got2)
			}
		})
	}

	// Block in the middle of a file: trimAddedNL must NOT strip newline before subsequent lines.
	mid := []byte("A=1\n" + Environment.begin + "X=1\n" + Environment.end + "B=2\n")
	gotMid, removed, err := Remove(mid, true)
	if err != nil || !removed || string(gotMid) != "A=1\nB=2\n" {
		t.Fatalf("middle Remove: removed=%v err=%v got=%q", removed, err, gotMid)
	}

	// Malformed inputs must be refused.
	for _, bad := range [][]byte{
		[]byte(Environment.begin + "X=1\n"),
		[]byte("X=1\n" + Environment.end),
		[]byte(Environment.end + Environment.begin),
		[]byte(Environment.begin + "X=1\n" + Environment.end + Environment.begin + "Y=2\n" + Environment.end),
		[]byte("# SUPPLY CHAIN HARDENING lookalike\n"),
		[]byte("A=1\r\n"),
		[]byte("A=1\x00\n"),
		[]byte{0xff, 0xfe, '\n'},
	} {
		if _, _, err := Remove(bad, false); err == nil {
			t.Errorf("Remove accepted malformed input %q", bad)
		}
	}
}
