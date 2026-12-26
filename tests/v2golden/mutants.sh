#!/bin/bash
# CONTROL for the v2 golden tests of internal/{policy,render,npmrc,envfile,selfcheck}:
# each line below breaks one rule (of v2's, or of v3's own) in a copy of the tree,
# and the tests of the package named last on the line (the mutated package when
# there is none) must then fail. Prints one line per mutant and exits non-zero if
# any survives. Run from the repo root, with Go:
#   bash tests/v2golden/mutants.sh [id-prefix]
# V*: render's checks, each deleted (S3C1-2, S3C1-3, S3C1-5); K*: regex
# weakening (S3C1R2-3); U*: output or ambient state planted in a pure package
# (S3C1-4, S3C1R2-2); W*: Merge's npm view (S3C1-1, S3C1-6, S3C1R2-1, S3C1R2-6).
set -u
root=$(pwd)
only="${1:-}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
survived=0
# Fields are separated by |~| (code holds |): id, package, file, the text to
# replace (its first occurrence), the replacement, optional package to test,
# and optional stdlib import to inject into `import (` (e.g. context, encoding/json).
while IFS= read -r line; do
  [ -n "$line" ] || continue
  id=${line%%"|~|"*}; rest=${line#*"|~|"}
  pkg=${rest%%"|~|"*}; rest=${rest#*"|~|"}
  file=${rest%%"|~|"*}; rest=${rest#*"|~|"}
  from=${rest%%"|~|"*}; rest=${rest#*"|~|"}
  tpkg=""; imp=""
  case "$rest" in
    *"|~|"*)
      to=${rest%%"|~|"*}; rest=${rest#*"|~|"}
      case "$rest" in
        *"|~|"*) tpkg=${rest%%"|~|"*}; imp=${rest#*"|~|"} ;;
        *) tpkg=$rest ;;
      esac ;;
    *) to=$rest ;;
  esac
  case "$id" in "$only"*) ;; *) continue ;; esac
  tpkg="${tpkg:-$pkg}"
  rm -rf "$work/t" && cp -r "$root" "$work/t"
  f="$work/t/internal/$pkg/$file"
  if [ -n "$imp" ]; then
    IMP="$imp" perl -0pi -e 's/^import \(/import (\n\t"$ENV{IMP}"/m or die "no import\n"' "$f" || { echo "$id: import failed"; survived=1; continue; }
  fi
  FROM="$from" TO="$to" perl -0pi -e 'my $n = s/\Q$ENV{FROM}\E/$ENV{TO}/; die "no match\n" unless $n' "$f" || { echo "$id: pattern not found"; survived=1; continue; }
  if ! (cd "$work/t" && go vet "./internal/$pkg" >/dev/null 2>&1); then
    echo "$id does not build ($pkg/$file)"; survived=1; continue
  fi
  if (cd "$work/t" && go test -count=1 "./internal/$tpkg" >/dev/null 2>&1); then
    echo "$id SURVIVED ($pkg/$file: $from)"; survived=1
  else
    echo "$id caught ($tpkg)"
  fi
done <<'LIST'
P1|~|policy|~|policy.go|~|return 1 + (h-1)/24|~|return max(1, h/24)
P2|~|policy|~|policy.go|~|return 1 + (h-1)/24|~|return 1 + h/24
P3|~|policy|~|policy.go|~|	if m <= 2 {|~|	if m <= 1 {
P4|~|policy|~|policy.go|~|vs[0].Less(MustVersion("11.2.0"))|~|vs[0].Less(MustVersion("11.1.0"))
P5|~|policy|~|policy.go|~|return v != nil && atLeast(v, "2.7.0")|~|return v == nil || atLeast(v, "2.7.0")
R1|~|render|~|templates.go|~|# Cargo supply-chain hardening — system defaults.|~|# Cargo supply-chain hardening - system defaults.
R2|~|render|~|render.go|~|s.ComposerAuditAbandoned + "\"    }")|~|s.ComposerAuditAbandoned + "\"\n    }")
R3|~|render|~|render.go|~|		if !strings.HasSuffix(p, "=") {|~|		if true {
R4|~|render|~|templates.go|~|		if !slices.Contains(hosts, h) {|~|		if !slices.Contains(hosts[:0], h) {
R5|~|render|~|templates.go|~|	if s.PnpmPreferFrozenLockfile != nil {|~|	if s.PnpmPreferFrozenLockfile == nil {
N1|~|npmrc|~|npmrc.go|~|i := strings.IndexByte(line, '\r')|~|i := strings.IndexByte(line, '\x00')
N2|~|npmrc|~|npmrc.go|~|	if at(2) == "\xc2\xa0" {|~|	if at(2) == "\xc2\xa1" {
N3|~|npmrc|~|npmrc.go|~|if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {|~|if false {
N4|~|npmrc|~|npmrc.go|~|	return selfcheck.Sum(algo, []byte(b.String())) == m|~|	return selfcheck.Sum(algo, []byte(b.String())) != m
N5|~|npmrc|~|npmrc.go|~|		case strings.Contains(s, "\n; Managed by supply-chain-harden action\n"):|~|		case false:
S1|~|selfcheck|~|selfcheck.go|~|		case excludeNewerRe.Match(l):|~|		case false:
S2|~|selfcheck|~|selfcheck.go|~|	for n := uint64(len(data)); n > 0; n >>= 8 {|~|	for n := uint64(0); n > 0; n >>= 8 {
S3|~|selfcheck|~|selfcheck.go|~|	case k == Bundler:|~|	case false:
S4|~|selfcheck|~|selfcheck.go|~|	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))|~|
S5|~|selfcheck|~|selfcheck.go|~|	for i := 0; i < 2 && i < len(ls); i++ {|~|	for i := 0; i < 1 && i < len(ls); i++ {
E1|~|envfile|~|envfile.go|~|	if at > 0 && !strings.HasSuffix(lines[at-1], "\n") {|~|	if false {
E2|~|envfile|~|envfile.go|~|		lines = append(lines[:n0:n0], lines[n1+1:]...)|~|		lines = append(lines[:n1+1:n1+1], lines[n1+1:]...)
V01|~|render|~|settings.go|~|	check("bun_auto", wordRe, s.BunAuto)|~|
V02|~|render|~|settings.go|~|	check("uv_allow_insecure_host", hostRe, s.UVAllowInsecureHost...)|~|
V03|~|render|~|settings.go|~|	check("pnpm_built_dependencies", pkgRe, s.PnpmBuiltDependencies...)|~|
V04|~|render|~|settings.go|~|	check("composer_audit_abandoned", wordRe, s.ComposerAuditAbandoned)|~|
V05|~|render|~|settings.go|~|	check("go_sumdb", goRe, s.GoSumDB)|~|
V06|~|render|~|settings.go|~|	check("go_proxy", goRe, s.GoProxy)|~|
V07|~|render|~|settings.go|~|	check("go_private", goRe, s.GoPrivate)|~|
V08|~|render|~|settings.go|~|	check("go_noproxy", goRe, s.GoNoProxy)|~|
V09|~|render|~|settings.go|~|	check("go_insecure", goRe, s.GoInsecure)|~|
V10|~|render|~|settings.go|~|	check("go_nosumdb", goRe, s.GoNoSumDB)|~|
V11|~|render|~|settings.go|~|	check("goflags_mod", goRe, s.GoFlagsMod)|~|
V12|~|render|~|settings.go|~|	check("pnpm_minimum_release_age_exclude", pkgRe, s.PnpmMinReleaseAgeExclude...)|~|
V13|~|render|~|settings.go|~|		check("bun_security_scanner", pkgRe, s.BunSecurityScanner)|~|
V14|~|render|~|settings.go|~|	check("yarn_checksum_behavior", wordRe, s.YarnChecksumBehavior)|~|
V15|~|render|~|settings.go|~|	check("yarn_unsafe_http_whitelist", hostRe, s.YarnUnsafeHTTPWhitelist...)|~|
V16|~|render|~|settings.go|~|	check("uv_index_strategy", wordRe, s.UVIndexStrategy)|~|
V17|~|render|~|settings.go|~|	check("cargo_cooldown_violation_action", wordRe, s.CargoCooldownViolationAction)|~|
V18|~|render|~|settings.go|~|		check("cargo_cooldown_allow_exact crate", crateRe, a.Crate)|~|
V19|~|render|~|settings.go|~|		check("cargo_cooldown_allow_exact version", versionRe, a.Version)|~|
V20|~|render|~|settings.go|~|		check("cargo_install_root", pathRe, s.CargoInstallRoot)|~|
V21|~|render|~|settings.go|~|	check("podman_allowed_registries", registryRe, s.PodmanAllowedRegistries...)|~|
V22|~|render|~|settings.go|~|		errs = append(errs, errors.New("pnpm_allowlist_conflict_action must be fail or warn"))|~|		_ = 0
V23|~|render|~|settings.go|~|namesOK && len(d) > 0 && s.PnpmAllowlistConflictAction != "warn"|~|namesOK && len(d) > 0 && s.PnpmAllowlistConflictAction == "never"
V24|~|render|~|settings.go|~|`^@?[a-zA-Z0-9_./-]+$`|~|`^@?[a-zA-Z0-9_.*/-]+$`
V25|~|render|~|settings.go|~|		if slices.Contains(s.PnpmMinReleaseAgeExclude, b) && !slices.Contains(out, b) {|~|		if slices.Contains(s.PnpmMinReleaseAgeExclude, b) {
V26|~|render|~|settings.go|~|	slices.Sort(out)|~|	_ = out
U01|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = now.Year(); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U02|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = now.Local(); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U03|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = time.Local; y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U04|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = now.Format(time.RFC3339); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U05|~|render|~|settings.go|~|	var errs []error|~|	var errs []error; fmt.Println(s.GoProxy)
U06|~|render|~|settings.go|~|	var errs []error|~|	var errs []error; fmt.Printf("%s", s.GoProxy)
U07|~|npmrc|~|npmrc.go|~|	if bytes.IndexByte(existing, 0) >= 0 {|~|	println(string(existing)); if bytes.IndexByte(existing, 0) >= 0 {|~|render
U08|~|npmrc|~|npmrc.go|~|	if bytes.IndexByte(existing, 0) >= 0 {|~|	print(string(existing)); if bytes.IndexByte(existing, 0) >= 0 {|~|render
U09|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = now.AddDate(0, 0, -2); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U10|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = fmt.Sprint(now); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U11|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = fmt.Errorf("%v", now); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U12|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	var _ fmt.Stringer = now; y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U13|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	var _s string; _, _ = fmt.Scanln(&_s); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U14|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	var _t time.Time; _ = _t.UnmarshalText(nil); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U15|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_ = context.WithTimeout; y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render|~|context
U16|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_, _ = json.Marshal(now); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render|~|encoding/json
U17|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	var _a any; for _, _a = range []time.Time{now} {}; _ = _a; y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U18|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	type _T time.Time; _ = fmt.Sprint(_T(now)); y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U19|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	var _a any; var _ok bool; _a, _ok = map[int]time.Time{0: now}[0]; _, _ = _a, _ok; y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
U20|~|policy|~|policy.go|~|	y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|	_m := map[any]int{}; _m[now] = 1; y, m, d := civilDate(now.Unix() - int64(h)*3600)|~|render
K01|~|render|~|settings.go|~|	wordRe     = regexp.MustCompile(`^[a-z][a-z-]*$`)|~|	wordRe     = regexp.MustCompile(`(?m)^[a-z][a-z-]*$`)
K02|~|render|~|settings.go|~|	hostRe     = regexp.MustCompile(`^[A-Za-z0-9*.:_-]+$`)|~|	hostRe     = regexp.MustCompile(`^[A-Za-z0-9*.:_'"-]+$`)
K03|~|render|~|settings.go|~|	hostRe     = regexp.MustCompile(`^[A-Za-z0-9*.:_-]+$`)|~|	hostRe     = regexp.MustCompile(`(?m)^[A-Za-z0-9*.:_-]+$`)
K04|~|render|~|settings.go|~|	registryRe = regexp.MustCompile(`^[A-Za-z0-9.:_-]+(/[A-Za-z0-9._-]+)*$`)|~|	registryRe = regexp.MustCompile(`^[A-Za-z0-9.:_"-]+(/[A-Za-z0-9._"-]+)*$`)
K05|~|render|~|settings.go|~|	pathRe     = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)|~|	pathRe     = regexp.MustCompile(`^/[A-Za-z0-9._'"/-]*$`)
K06|~|render|~|settings.go|~|	crateRe    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)|~|	crateRe    = regexp.MustCompile(`^[A-Za-z0-9_"-]+$`)
K07|~|render|~|settings.go|~|	versionRe  = regexp.MustCompile(`^[0-9A-Za-z.+-]+$`)|~|	versionRe  = regexp.MustCompile(`^[0-9A-Za-z."+-]+$`)
K08|~|render|~|settings.go|~|	goRe = regexp.MustCompile(`^[A-Za-z0-9.,:/|*_+=@%~-]*$`)|~|	goRe = regexp.MustCompile("^[A-Za-z0-9.,:/|*_+=@%~\\n-]*$")
K09|~|render|~|settings.go|~|	goRe = regexp.MustCompile(`^[A-Za-z0-9.,:/|*_+=@%~-]*$`)|~|	goRe = regexp.MustCompile(`(?m)^[A-Za-z0-9.,:/|*_+=@%~-]*$`)
W01|~|npmrc|~|npmrc.go|~|	if d := s.dropV2(seg); d || len(nv.targets) == 0 || s.stricter {|~|	if d := s.dropV2(seg); d || len(nv.targets) >= 0 || s.stricter {
W02|~|npmrc|~|npmview.go|~|		if j := strings.IndexByte(seg, ']'); j > 0 && allJSSpace(seg[j+1:]) {|~|		if j := strings.IndexByte(seg, ']'); j > 0 && strings.Trim(seg[j+1:], " \t") == "" {
W03|~|npmrc|~|npmview.go|~|		j, ok, deep := parseJSON(v)|~|		j, ok, deep := parseJSON(v); ok = false && ok
W04|~|npmrc|~|npmview.go|~|			if ms := s.mayBe(p); len(ms) > 0 {|~|			if ms := []string(nil); len(ms) > 0 {
W05|~|npmrc|~|npmview.go|~|	if !isArray && (val.kind == jsNull || val.kind == jsObj) {|~|	if !isArray && val.kind == jsObj {
W06|~|npmrc|~|npmview.go|~|(v == "false" || v == "null")|~|(v == "null")
W07|~|npmrc|~|npmrc.go|~|					s.stricter = true|~|					s.stricter = false
W08|~|npmrc|~|npmview.go|~|		if p != "__proto__" {|~|		if true {
W09|~|npmrc|~|npmview.go|~|					sec.targets, sec.dyn, secBefore = s.resolveTop(top)|~|					sec.targets, sec.dyn, secBefore = nil, false, false
W10|~|npmrc|~|npmview.go|~|		if strings.Contains(valText, "\u2028") || strings.Contains(valText, "\u2029") {|~|		if false {
W11|~|npmrc|~|npmrc.go|~|		if !d && nv.before && s.ours("min-release-age") {|~|		if false && !d && nv.before && s.ours("min-release-age") {
W12|~|npmrc|~|npmview.go|~|&& (npm10 || s[k] != '?') {|~|&& (s[k] != '?') {
W13|~|npmrc|~|npmrc.go|~|	kept = s.dropCascades(kept)|~|	_ = s.dropCascades
W14|~|npmrc|~|npmview.go|~|		return jsNumString(f)|~|		_ = f; return v.s
W15|~|npmrc|~|npmview.go|~|				if r >= 0xd800 && r < 0xe000 {|~|				if false && r >= 0xd800 && r < 0xe000 {
W16|~|npmrc|~|npmview.go|~|			seg := decodeUTF8(ks.text)|~|			seg := ks.text
W17|~|npmrc|~|npmrc.go|~|	s.section = prevSection|~|	_ = prevSection
W18|~|npmrc|~|npmrc.go|~|	if nv.inSection && len(nv.targets) > 0 {|~|	if false && nv.inSection && len(nv.targets) > 0 {
LIST
exit "$survived"
