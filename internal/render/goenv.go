package render

// GoEnvMarker is the line-1 header written to the file-backed Go env file.
const GoEnvMarker = "# Managed by supply-chain-hardening"

// GoEnv renders the file-backed Go environment file (decision 24:
// ~/.config/go/env on Linux, ~/Library/Application Support/go/env on macOS).
// It mirrors action/harden.sh's Go variables so Go stays hardened in non-PAM
// environments, macOS, and --home-only agent VMs, and deliberately omits
// GOFLAGS=-mod=readonly (which causes Go to ignore vendor/). Kept outside
// Render() so TestRenderMatchesV2's v2 role goldens remain byte-identical.
//
// DECISION FOR ERIC (decision 24): the v2 Ansible role sets Go variables only
// in the env layer (/etc/profile.d, /etc/environment); v3 also writes go/env.
// MEASURED 2026-12-08 with go 1.25: `go env` accepts the leading comment line
// and reads GOTOOLCHAIN, GOSUMDB, GOPROXY, and empty overrides cleanly (rc=0).
func GoEnv(s Settings) ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	var w writer
	w.line(GoEnvMarker)
	w.line("GOTOOLCHAIN=local")
	w.line("GOSUMDB=", s.GoSumDB)
	w.line("GOPROXY=", s.GoProxy)
	w.line("GOPRIVATE=", s.GoPrivate)
	w.line("GONOPROXY=", s.GoNoProxy)
	w.line("GOINSECURE=", s.GoInsecure)
	w.line("GONOSUMDB=", s.GoNoSumDB)
	return w.bytes(), nil
}
