//go:build linux || darwin || windows

package verify

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGoSettingSources(t *testing.T) {
	const other = "/tmp/private-go-choice"
	const alt = "-modfile=" + other + ".mod"
	const clean = "-mod=readonly"
	const hook = "-toolexec=" + other
	for _, tc := range []struct {
		name, flags, work string
		env               map[string]string
		want, contains    string
	}{
		{"defaults", "", "", nil, StatusOK, ""},
		{"ordinary flags", clean + " -trimpath", "off", nil, StatusOK, ""},
		{"empty module", "-modfile=", "", nil, StatusOK, ""},
		{"saved reset", alt + " --modfile=", "", nil, StatusOK, ""},
		{"session reset", alt, "", map[string]string{"GOFLAGS": alt + " '-modfile='"}, StatusOK, "GOFLAGS"},
		{"selected last", "-modfile= " + alt, "", nil, StatusGAP, "GOFLAGS"},
		{"session selected last", "", "", map[string]string{"GOFLAGS": "--modfile= " + alt}, StatusGAP, "GOFLAGS"},
		{"reset one build flag", hook + " -overlay=", "", nil, StatusWEAK, "GOFLAGS"},
		{"independent module", alt + " -toolexec=", "", nil, StatusGAP, "GOFLAGS"},
		{"reset build flags", hook + " -overlay=other -overlay= --toolexec=", "", nil, StatusOK, ""},
		{"session overlay clear", "", "", map[string]string{"GOFLAGS": "-overlay="}, StatusOK, ""},
		{"session exec clear", "", "", map[string]string{"GOFLAGS": "-toolexec="}, StatusOK, ""},
		{"missing argument", "-modfile -modfile=", "", nil, StatusGAP, "GOFLAGS"},
		{"broken reset", alt + " '-modfile=", "", nil, StatusGAP, "GOFLAGS"},
		{"saved module", alt, "", nil, StatusGAP, "GOFLAGS"},
		{"quoted", `"--modfile=/tmp/private-go-choice a.mod"`, "", nil, StatusGAP, "GOFLAGS"},
		{"broken flags", "'" + alt, "", nil, StatusGAP, "GOFLAGS"},
		{"saved workspace", "", other, nil, StatusGAP, "GOWORK"},
		{"module empty session", alt, "", map[string]string{"GOFLAGS": ""}, StatusGAP, "GOFLAGS"},
		{"work empty session", "", other, map[string]string{"GOWORK": ""}, StatusGAP, "GOWORK"},
		{"session overrides module", alt, "", map[string]string{"GOFLAGS": clean}, StatusOK, "GOFLAGS"},
		{"session overrides workspace", "", other, map[string]string{"GOWORK": "off"}, StatusOK, "GOWORK"},
		{"independent fields", alt, other, map[string]string{"GOFLAGS": clean}, StatusGAP, "GOWORK"},
		{"tool selection", hook, "", nil, StatusWEAK, "GOFLAGS"},
		{"file overlay", "-overlay=" + other, "", nil, StatusWEAK, "GOFLAGS"},
		{"session module", clean, "", map[string]string{"GOFLAGS": alt}, StatusGAP, "GOFLAGS"},
		{"session workspace", "", "off", map[string]string{"GOWORK": other}, StatusGAP, "GOWORK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var values map[string]string
			if err := json.Unmarshal([]byte(d60GoEnvOut), &values); err != nil {
				t.Fatal(err)
			}
			values["GOFLAGS"], values["GOWORK"] = tc.flags, tc.work
			data, err := json.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			tool := map[string]string{"env GOTOOLCHAIN": "local\n", d60GoEnvArgs: string(data)}
			rep, _ := d631Run(t, d631Setup{env: tc.env, tools: map[string]map[string]string{"go": tool}})
			row := findRow(t, rep, "go checksum verification")
			if row.Status != tc.want || !strings.Contains(row.Detail, tc.contains) {
				t.Errorf("want %s mentioning %q, got %+v", tc.want, tc.contains, row)
			}
			if strings.Contains(d54Text(t, rep), other) {
				t.Fatal("reported a setting value")
			}
			assertCountInvariant(t, rep)
			for _, mode := range []string{"any", "config"} {
				if (rep.ExitCode(false, mode) == 1) != (tc.want == StatusGAP) {
					t.Errorf("%s exit disagrees: %+v", mode, rep.Result)
				}
			}
		})
	}
}

func TestGoSwitchingApplicability(t *testing.T) {
	for _, tc := range []struct{ version, answer, want string }{
		{"go1.20.14", "\n", StatusNA}, {"go1.19", "\n", StatusNA}, {"go1.21.0", "\n", StatusGAP},
		{"go1.21.0", "auto\n", StatusGAP}, {"go1.25.14", "local\n", StatusOK},
		{"go1.20.14", "", StatusGAP}, {"", "\n", StatusGAP}, {"go1.20oops", "\n", StatusGAP},
		{"go1.020", "\n", StatusGAP}, {"go1.20.0.0", "\n", StatusGAP}, {"go1.21", "\n", StatusGAP},
	} {
		t.Run(tc.version+"-"+tc.want, func(t *testing.T) {
			tool := map[string]string{d60GoEnvArgs: strings.TrimSuffix(d60GoEnvOut, "}") + `,"GOVERSION":"` + tc.version + `"}`}
			if tc.answer != "" {
				tool["env GOTOOLCHAIN"] = tc.answer
			}
			rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}})
			row := findRow(t, rep, "go toolchain switching")
			if row.Status != tc.want || (tc.want == StatusNA && row.Evidence != EvidenceByDesign) {
				t.Errorf("want %s, got %+v", tc.want, row)
			}
			if got := findRow(t, rep, "go checksum verification"); got.Status != StatusOK {
				t.Errorf("lost checksum: %+v", got)
			}
			if (rep.ExitCode(false, "any") == 1) != (tc.want == StatusGAP) {
				t.Errorf("unexpected exit: %+v", rep.Result)
			}
		})
	}
}

func TestGoIncompleteRedirectReadback(t *testing.T) {
	for _, bad := range []string{`"GOFLAGS":null,"GOWORK":""`, `"GOFLAGS":""`, `"GOWORK":""`} {
		tool := map[string]string{"env GOTOOLCHAIN": "local\n", d60GoEnvArgs: `{"GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":"","GO111MODULE":"",` + bad + `}`}
		rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}})
		if r := findRow(t, rep, "go checksum verification"); r.Status != StatusGAP || rep.ExitCode(false, "config") != 0 || rep.ExitCode(false, "any") != 1 {
			t.Errorf("incomplete readback: %+v", r)
		}
	}
}

func TestGoVersionIndependentOfChecksumEvidence(t *testing.T) {
	tool := map[string]string{"env GOTOOLCHAIN": "\n", d60GoEnvArgs: `{"GOVERSION":"go1.20.14","GOFLAGS":null}`}
	rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}})
	if row := findRow(t, rep, "go toolchain switching"); row.Status != StatusNA {
		t.Errorf("lost independent version evidence: %+v", row)
	}
	if row := findRow(t, rep, "go checksum verification"); row.Status != StatusGAP || rep.ExitCode(false, "any") != 1 || rep.ExitCode(false, "config") != 0 {
		t.Errorf("unexpected gap or exit: %+v %+v", row, rep.Result)
	}
}

func TestGoPartialReadbackKeepsBadSettings(t *testing.T) {
	tool := map[string]string{"env GOTOOLCHAIN": "local\n", d60GoEnvArgs: `{"GOSUMDB":"off","GONOSUMDB":"","GOPRIVATE":"","GO111MODULE":"","GOFLAGS":"","GOWORK":null}`}
	rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}})
	if row := findRow(t, rep, "go checksum verification"); row.Status != StatusGAP || rep.ExitCode(false, "config") != 1 || !strings.Contains(row.Detail, "GOSUMDB") {
		t.Errorf("missing key masked explicit checksum override: %+v", row)
	}
	for _, tc := range []struct{ key, value string }{
		{"GOSUMDB", "off"}, {"GOPRIVATE", "private.example"}, {"GONOSUMDB", "private.example"},
		{"GO111MODULE", "off"}, {"GOFLAGS", "-modfile=/tmp/private.mod"}, {"GOWORK", "/tmp/private.work"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			data := `{"GOVERSION":"go1.20.14","` + tc.key + `":"` + tc.value + `"}`
			tool := map[string]string{"env GOTOOLCHAIN": "\n", d60GoEnvArgs: data}
			rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}})
			row := findRow(t, rep, "go checksum verification")
			if row.Status != StatusGAP || rep.ExitCode(false, "config") != 1 || !strings.Contains(row.Detail, tc.key) ||
				!strings.Contains(row.Detail, "incomplete") || strings.Contains(row.Detail, "private.") {
				t.Errorf("lost known setting or incomplete readback: %+v %+v", row, rep.Result)
			}
			if got := findRow(t, rep, "go toolchain switching"); got.Status != StatusNA {
				t.Errorf("version ignored: %+v", got)
			}
		})
	}
}

func TestGoReadbackFieldTypes(t *testing.T) {
	for _, tc := range []struct {
		reply, answer, switching string
		configExit               int
	}{
		{`{"GOSUMDB":"off","GOWORK":false}`, "local\n", StatusOK, 1},
		{`{"GOVERSION":"go1.20.14","GOFLAGS":[]}`, "\n", StatusNA, 0},
		{`{"GOSUMDB":"off","GOWORK":`, "local\n", StatusOK, 0},
		{`{"GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":"","GO111MODULE":"","GOFLAGS":"","GOWORK":{}}`, "local\n", StatusOK, 0},
	} {
		tool := map[string]string{"env GOTOOLCHAIN": tc.answer, d60GoEnvArgs: tc.reply}
		rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}})
		row := findRow(t, rep, "go checksum verification")
		if row.Status != StatusGAP || rep.ExitCode(false, "config") != tc.configExit ||
			findRow(t, rep, "go toolchain switching").Status != tc.switching {
			t.Errorf("incorrect handling of %s: %+v %+v", tc.reply, row, rep.Result)
		}
	}
}

func TestGoReadbackAmbiguousInheritance(t *testing.T) {
	const reply = `{"GOSUMDB":"off","GONOSUMDB":"private.example","GOPRIVATE":"private.example","GO111MODULE":"","GOFLAGS":"","GOWORK":""}`
	tool := map[string]string{"env GOTOOLCHAIN": "local\n", d60GoEnvArgs: reply}
	rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}})
	row := findRow(t, rep, "go checksum verification")
	if row.Status != StatusGAP || !strings.Contains(row.Detail, "GOSUMDB") || strings.Contains(row.Detail, "GONOSUMDB") || strings.Contains(row.Detail, "private.example") {
		t.Errorf("wrong attribution or leaked setting: %+v", row)
	}
}

func TestGoDuplicateOrUnattributedReadback(t *testing.T) {
	for _, fields := range []string{
		`"GOWORK":false,"GOWORK":""`, `"GOWORK":"","GOWORK":false`,
		`"GOWORK":"/tmp/private.work","GO\u0057ORK":""`,
	} {
		data := `{"GOVERSION":"go1.20.14","GOSUMDB":"sum.golang.org","GONOSUMDB":"","GOPRIVATE":"","GO111MODULE":"","GOFLAGS":"",` + fields + `}`
		values, complete := goSettings(data)
		if _, exists := values["GOWORK"]; complete || exists || values["GOVERSION"] != "go1.20.14" {
			t.Error("trusted repeated field or lost independent evidence")
		}
	}
	const data = `{"GOENV":"/home/u/.config/go/env","GONOSUMDB":"private.example","GOPRIVATE":false}`
	tool := map[string]string{"env GOTOOLCHAIN": "local\n", d60GoEnvArgs: data}
	for _, suffix := range []string{"", "GONOSUMDB=\n"} {
		files := map[string]string{"/home/u/.config/go/env": "GOPRIVATE=private.example\n" + suffix}
		rep, _ := d631Run(t, d631Setup{tools: map[string]map[string]string{"go": tool}, files: files})
		row := findRow(t, rep, "go checksum verification")
		if rep.ExitCode(false, "config") != 1 || !strings.Contains(row.Detail, "GONOSUMDB") ||
			strings.Contains(row.Detail, "sch apply") || strings.Contains(row.Detail, "private.example") {
			t.Errorf("unsupported repair advice: %+v", row)
		}
	}
}
