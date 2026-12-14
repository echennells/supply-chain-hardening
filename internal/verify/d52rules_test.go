package verify

import (
	"slices"
	"testing"
)

// Decisions 52 and 54: the per-tool table, as rounds 2E-zshenv-followup2-2
// and -3 MEASURED it (tools/e2e/case.sh, case2.sh, casego.sh, and the
// review's rv2-case2.sh; each spelling set alone in a clean environment,
// read back with the tool's own config query or an effect; the separator
// forms also through the tools' own name code, d54oracle_test.go). read
// lists the spellings the tool took as the variable, ignored those it did
// not. envKey must agree with every row. Spellings yarn reads that verify
// leaves to the catch-all row (non-ASCII) are in d52CatchAll (d55_test.go).
var d52Table = []struct {
	tools, name   string
	read, ignored []string
}{
	{"npm 10.9.9, 11.21.3", "NPM_CONFIG_SAVE_EXACT",
		[]string{"NPM_CONFIG_SAVE_EXACT", "npm_config_save_exact", "Npm_Config_Save_Exact", "npm_config_save-exact", "NPM_CONFIG_SAVE-EXACT"},
		[]string{"NPM_CONFIG_SAVE__EXACT", "npm_config__save_exact", "npm_config_save_exact_", "npm_config_save.exact", "npm_config_\u017fave_exact"}},
	{"npm 10.9.9, 11.21.3", "NPM_CONFIG_IGNORE_SCRIPTS",
		[]string{"NPM_CONFIG_IGNORE_SCRIPTS", "npm_config_ignore_scripts", "Npm_Config_Ignore_Scripts", "nPm_CoNfIg_IgNoRe_ScRiPtS", "npm_config_ignore-scripts"}, nil},
	{"pnpm 10.34.10 (npm's names; no pnpm_config_ at all)", "npm_config_minimum_release_age",
		[]string{"npm_config_minimum_release_age", "NPM_CONFIG_MINIMUM_RELEASE_AGE", "Npm_Config_Minimum_Release_Age", "npm_config_minimum-release-age"}, nil},
	{"pnpm 10.34.10", "npm_config_ignore_scripts",
		[]string{"npm_config_ignore_scripts", "Npm_Config_Ignore_Scripts"}, nil},
	// Upper case: 11.29.1, 12.2.1 and 12.29.0 read it; 11.0.2 to 11.0.4 do
	// not (taken, the conservative side).
	{"pnpm 11.0.2 to 12.29.0", "pnpm_config_minimum_release_age",
		[]string{"pnpm_config_minimum_release_age", "PNPM_CONFIG_MINIMUM_RELEASE_AGE"},
		[]string{"Pnpm_Config_Minimum_Release_Age", "pnpm_config_MINIMUM_RELEASE_AGE", "PNPM_CONFIG_minimum_release_age", "pnpm_config_minimum-release-age"}},
	{"pnpm 11.0.2 to 12.29.0", pnpmStrictEnv,
		[]string{pnpmStrictEnv, "PNPM_CONFIG_MINIMUM_RELEASE_AGE_STRICT"},
		[]string{"Pnpm_Config_Minimum_Release_Age_Strict", "pnpm_config_minimum-release-age-strict"}},
	{"pnpm 11.0.2 to 12.29.0", "pnpm_config_ignore_scripts",
		[]string{"pnpm_config_ignore_scripts", "PNPM_CONFIG_IGNORE_SCRIPTS"}, []string{"Pnpm_Config_Ignore_Scripts"}},
	{"yarn 4.19.0", "YARN_NPM_MINIMAL_AGE_GATE",
		[]string{"YARN_NPM_MINIMAL_AGE_GATE", "yarn_npm_minimal_age_gate", "Yarn_Npm_Minimal_Age_Gate", "yarn_npm-minimal-age-gate",
			"YARN_NPM__MINIMAL_AGE_GATE", "YARN_NPM_MINIMAL_AGE_GATE_", "YARN_NPM.MINIMAL.AGE.GATE"},
		[]string{"YARN_NPM_MINIMAL_AGE_GATES", "YARN_NPMMINIMAL_AGE_GATE"}},
	{"yarn 4.19.0", "YARN_ENABLE_SCRIPTS",
		[]string{"YARN_ENABLE_SCRIPTS", "yarn_enable_scripts", "Yarn_Enable_Scripts", "yarn_enable-scripts", "YaRn_EnAbLe_ScRiPtS",
			"YARN_ENABLE__SCRIPTS", "YARN__ENABLE_SCRIPTS", "YARN_ENABLE_SCRIPTS_", "yarn_enable__scripts", "YARN_ENABLE.SCRIPTS",
			"YARN_ENABLE SCRIPTS", "YARN_ENABLE_SCRIPTS\t", "YARN_ ENABLE_SCRIPTS", "YARN_ENABLE-_-SCRIPTS", "YARN_.ENABLE_SCRIPTS"},
		[]string{"YARN_ENABLESCRIPTS", "YARN_ENABLE_SCRIPTS2", "yarn_enable_\u017fcripts"}},
	{"yarn 4.19.0", "YARN_NPM_PREAPPROVED_PACKAGES",
		[]string{"YARN_NPM_PREAPPROVED_PACKAGES", "yarn_npm_preapproved_packages", "Yarn_Npm_Preapproved_Packages", "yarn_npm-preapproved-packages",
			"YARN_NPM_PREAPPROVED__PACKAGES", "YARN__NPM_PREAPPROVED_PACKAGES"},
		nil},
	{"pip 24.0, 26.3.1", "PIP_NO_BINARY",
		[]string{"PIP_NO_BINARY", "PIP_No_Binary", "PIP_no_binary", "PIP_no-binary", "PIP___NO_BINARY", "PIP_--no-binary", "PIP_-_NO_BINARY"},
		[]string{"pip_no_binary", "Pip_No_Binary", "Pip_NO_BINARY", "pip_NO_BINARY", "PIP____NO_BINARY", "PIP_NO__BINARY", "PIP_NO_BINARY_", "Pip___NO_BINARY"}},
	{"pip 24.0, 26.3.1", "PIP_ONLY_BINARY",
		[]string{"PIP_ONLY_BINARY", "PIP_Only_Binary", "PIP_only-binary", "PIP___ONLY_BINARY", "PIP_-_only_binary"},
		[]string{"pip_only_binary", "Pip_Only_Binary", "PIP_ONLY BINARY", "PIP_ONLY.BINARY"}},
	{"pip 24.0, 26.3.1", "PIP_UPLOADED_PRIOR_TO",
		[]string{"PIP_UPLOADED_PRIOR_TO", "PIP_Uploaded_Prior_To", "PIP_uploaded-prior-to", "PIP___UPLOADED_PRIOR_TO", "PIP_--uploaded-prior-to", "PIP_-_UPLOADED_PRIOR_TO"},
		[]string{"pip_uploaded_prior_to", "Pip_Uploaded_Prior_To", "PIP____UPLOADED_PRIOR_TO", "PIP_UPLOADED__PRIOR_TO", "PIP_UPLOADED_PRIOR_TO_", "PIP_UPLOADED_PR\u0131OR_TO"}},
	// The file is loaded under the exact name only; another spelling is an
	// option pip lists and does not load.
	{"pip 24.0, 26.3.1", "PIP_CONFIG_FILE",
		[]string{"PIP_CONFIG_FILE"}, []string{"PIP_Config_File", "PIP_config_file", "PIP_config-file", "pip_config_file", "Pip_Config_File", "PIP___CONFIG_FILE", "PIP_--config-file"}},
	{"uv 0.13.10, 0.13.15", "UV_EXCLUDE_NEWER", []string{"UV_EXCLUDE_NEWER"}, []string{"uv_exclude_newer", "Uv_Exclude_Newer", "UV_exclude-newer"}},
	{"uv 0.13.10, 0.13.15", "UV_NO_CONFIG", []string{"UV_NO_CONFIG"}, []string{"uv_no_config", "Uv_No_Config", "UV_no-config"}},
	{"uv 0.13.10, 0.13.15", "UV_INDEX_URL", []string{"UV_INDEX_URL"}, []string{"uv_index_url", "Uv_Index_Url", "UV_index-url"}},
	{"Poetry 2.5.3", "POETRY_SOLVER_MIN_RELEASE_AGE", []string{"POETRY_SOLVER_MIN_RELEASE_AGE"},
		[]string{"poetry_solver_min_release_age", "Poetry_Solver_Min_Release_Age", "POETRY_solver-min-release-age"}},
	{"Poetry 2.5.3", "POETRY_VIRTUALENVS_CREATE", []string{"POETRY_VIRTUALENVS_CREATE"}, []string{"poetry_virtualenvs_create", "Poetry_Virtualenvs_Create"}},
	{"Poetry 2.5.3", "POETRY_CONFIG_DIR", []string{"POETRY_CONFIG_DIR"}, []string{"poetry_config_dir"}},
	{"Composer 2.11.3", "COMPOSER_CACHE_DIR", []string{"COMPOSER_CACHE_DIR"}, []string{"composer_cache_dir", "Composer_Cache_Dir", "COMPOSER_cache-dir"}},
	{"Composer 2.11.3", "COMPOSER_HOME", []string{"COMPOSER_HOME"}, []string{"composer_home", "Composer_Home", "COMPOSER_home"}},
	{"Bundler 2.4.20, 4.1.2", "BUNDLE_FROZEN", []string{"BUNDLE_FROZEN"}, []string{"bundle_frozen", "Bundle_Frozen", "BUNDLE_frozen"}},
	{"Bundler 2.4.20, 4.1.2", "BUNDLE_COOLDOWN", []string{"BUNDLE_COOLDOWN"}, []string{"bundle_cooldown", "Bundle_Cooldown", "BUNDLE_cooldown"}},
	{"Bundler 2.4.20, 4.1.2", "BUNDLE_APP_CONFIG", []string{"BUNDLE_APP_CONFIG"}, []string{"bundle_app_config", "Bundle_App_Config", "BUNDLE_app-config"}},
	{"cargo 1.100.1", "CARGO_TARGET_DIR", []string{"CARGO_TARGET_DIR"}, []string{"cargo_target_dir", "Cargo_Target_Dir", "CARGO_target-dir"}},
	{"cargo 1.100.1", "CARGO_HOME", []string{"CARGO_HOME"}, []string{"cargo_home", "Cargo_Home", "CARGO_home"}},
	{"cargo 1.100.1", "RUSTC_WRAPPER", []string{"RUSTC_WRAPPER"}, []string{"rustc_wrapper", "Rustc_Wrapper", "RUSTC_wrapper"}},
	{"go 1.24.2, 1.25.14", "GOSUMDB", []string{"GOSUMDB"}, []string{"gosumdb", "Gosumdb"}},
	{"go 1.24.2, 1.25.14", "GOTOOLCHAIN", []string{"GOTOOLCHAIN"}, []string{"gotoolchain", "Gotoolchain"}},
	{"go 1.24.2, 1.25.14", "GOFLAGS", []string{"GOFLAGS"}, []string{"goflags", "Goflags"}},
	{"go 1.24.2, 1.25.14", "GOPRIVATE", []string{"GOPRIVATE"}, []string{"goprivate", "Goprivate"}},
	{"go 1.24.2, 1.25.14", "GONOSUMDB", []string{"GONOSUMDB"}, []string{"gonosumdb", "Gonosumdb"}},
	{"go 1.24.2, 1.25.14", "GOPROXY", []string{"GOPROXY"}, []string{"goproxy", "Goproxy"}},
	{"go 1.24.2, 1.25.14", "GONOPROXY", []string{"GONOPROXY"}, []string{"gonoproxy", "Gonoproxy"}},
	{"go 1.24.2, 1.25.14", "GOINSECURE", []string{"GOINSECURE"}, []string{"goinsecure", "Goinsecure"}},
	{"go 1.24.2", "GOENV", []string{"GOENV"}, []string{"goenv", "Goenv"}},
	{"bun 1.4.5", "BUN_CONFIG_REGISTRY", []string{"BUN_CONFIG_REGISTRY"}, []string{"bun_config_registry", "Bun_Config_Registry", "BUN_CONFIG_registry"}},
	{"node 22.23.5", "NODE_OPTIONS", []string{"NODE_OPTIONS"}, []string{"node_options", "Node_Options", "NODE_options"}},
	{"Python 3.12.3", "PYTHONSAFEPATH", []string{"PYTHONSAFEPATH"}, []string{"pythonsafepath", "Pythonsafepath", "PYTHONsafepath"}},
	{"Python 3.12.3", "PYTHONPATH", []string{"PYTHONPATH"}, []string{"pythonpath", "Pythonpath"}},
	{"Python 3.12.3", "PYTHONSTARTUP", []string{"PYTHONSTARTUP"}, []string{"pythonstartup", "Pythonstartup"}},
}

func TestD52_EachToolsCaseRule(t *testing.T) {
	for _, tc := range d52Table {
		env := map[string]string{}
		for _, s := range append(slices.Clone(tc.read), tc.ignored...) {
			env[s] = "x"
		}
		want := slices.Clone(tc.read)
		slices.Sort(want)
		if got := envSpellings(env, tc.name); !slices.Equal(got, want) {
			t.Errorf("%s, %s: read %v, want %v", tc.tools, tc.name, got, want)
		}
	}
}
