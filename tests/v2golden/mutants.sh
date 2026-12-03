#!/bin/bash
# CONTROL for the v2 golden tests of internal/{policy,render,npmrc,envfile,selfcheck}:
# each line below breaks one rule of v2's in a copy of the tree, and the package's
# tests must then fail. Prints one line per mutant and exits non-zero if any
# survives. Run from the repo root, with Go:  bash tests/v2golden/mutants.sh
set -u
root=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
survived=0
while IFS='|' read -r id pkg file from to; do
  [ -n "$id" ] || continue
  rm -rf "$work/t" && cp -r "$root" "$work/t"
  f="$work/t/internal/$pkg/$file"
  FROM="$from" TO="$to" perl -0pi -e 'my $n = s/\Q$ENV{FROM}\E/$ENV{TO}/; die "no match\n" unless $n' "$f" || { echo "$id: pattern not found"; survived=1; continue; }
  if (cd "$work/t" && go test -count=1 "./internal/$pkg" >/dev/null 2>&1); then
    echo "$id SURVIVED ($pkg/$file: $from)"; survived=1
  else
    echo "$id caught ($pkg)"
  fi
done <<'LIST'
P1|policy|policy.go|return max(1, h/24)|return h/24
P2|policy|policy.go|		d = h / 24|		d = h / 25
P3|policy|policy.go|	if m <= 2 {|	if m <= 1 {
P4|policy|policy.go|vs[0].Less(MustVersion("11.2.0"))|vs[0].Less(MustVersion("11.1.0"))
P5|policy|policy.go|return v != nil && atLeast(v, "2.7.0")|return v == nil || atLeast(v, "2.7.0")
R1|render|templates.go|# Cargo supply-chain hardening — system defaults.|# Cargo supply-chain hardening - system defaults.
R2|render|render.go|		w.text("    }")|		w.text("\n    }")
R3|render|render.go|		if !strings.HasSuffix(p, "=") {|		if true {
R4|render|templates.go|		if !slices.Contains(hosts, h) {|		if true {
R5|render|templates.go|	if s.PnpmPreferFrozenLockfile != nil {|	if s.PnpmPreferFrozenLockfile == nil {
N1|npmrc|npmrc.go|i := strings.IndexByte(line, '\r')|i := strings.IndexByte(line, '\x00')
N2|npmrc|npmrc.go|	if at(2) == "\xc2\xa0" {|	if at(2) == "\xc2\xa1" {
N3|npmrc|npmrc.go|if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {|if false {
N4|npmrc|npmrc.go|	return selfcheck.Sum(algo, []byte(b.String())) == m|	return false
N5|npmrc|npmrc.go|		case strings.Contains(s, "\n; Managed by supply-chain-harden action\n"):|		case false:
S1|selfcheck|selfcheck.go|		case excludeNewerRe.Match(l):|		case false:
S2|selfcheck|selfcheck.go|	for n := uint64(len(data)); n > 0; n >>= 8 {|	for n := uint64(0); n > 0; n >>= 8 {
S3|selfcheck|selfcheck.go|	case k == Bundler:|	case false:
S4|selfcheck|selfcheck.go|	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))|
S5|selfcheck|selfcheck.go|	for i := 0; i < 2 && i < len(ls); i++ {|	for i := 0; i < 1 && i < len(ls); i++ {
E1|envfile|envfile.go|	if at > 0 && !strings.HasSuffix(lines[at-1], "\n") {|	if false {
E2|envfile|envfile.go|		lines = append(lines[:n0:n0], lines[n1+1:]...)|		lines = append(lines[:n1+1:n1+1], lines[n1+1:]...)
LIST
exit "$survived"
