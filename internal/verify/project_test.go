//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
)

func TestProjectLimits(t *testing.T) {
	for _, tc := range []struct{ file, data, gate, grade string }{
		{"package.json", `{"scripts":{"postinstall":"TestMarker928"}}`, "yarn lifecycle scripts blocked", StatusGAP},
		{"package.json", `{"dependenciesMeta":{"TestMarker928":{"built":true}}}`, "yarn lifecycle scripts blocked", StatusGAP},
		{"package.json", `{"dependenciesMeta":{"TestMarker928":{"built":false}},"scripts":{"test":"TestMarker928"}}`, "yarn lifecycle scripts blocked", StatusOK},
		{"package.json", `{"packageManager":"yarn@4.9.4"}`, "yarn age gate", StatusGAP},
		{"package.json", `{"packageManager":"yarn@4.19.0+sha512.TestMarker928"}`, "yarn age gate", StatusOK},
		{"package.json", `{TestMarker928`, "yarn age gate", StatusWEAK},
		{".npmrc", "@TestMarker928:registry=https://TestMarker928/", "npm age gate", StatusWEAK},
		{".npmrc", "registry=https://TestMarker928/", "npm age gate", StatusWEAK},
		{".npmrc", "color=true", "npm age gate", StatusOK},
		{"pnpm-workspace.yaml", "registry: https://TestMarker928/", "pnpm age gate", StatusWEAK},
		{"pnpm-workspace.yaml", "registries:\n  default: https://TestMarker928/", "pnpm age gate", StatusWEAK},
	} {
		t.Run(tc.gate+" "+tc.grade, func(t *testing.T) {
			s := d631All(t)
			s.files["/work/ws/"+tc.file] = tc.data
			r, _ := d631Run(t, s)
			assertCountInvariant(t, r)
			if row := findRow(t, r, tc.gate); row.Status != tc.grade {
				t.Errorf("%+v", row)
			}
			for _, row := range r.Rows {
				if strings.Contains(row.Detail, "TestMarker928") {
					t.Errorf("exposed project data in %s", row.Protection)
				}
			}
		})
	}
}

func TestComposerOperationsEvent(t *testing.T) {
	for _, tc := range []struct{ events, want string }{
		{render.ComposerSkipScripts, StatusOK},
		{strings.ReplaceAll(render.ComposerSkipScripts, ",pre-operations-exec", ""), StatusGAP},
	} {
		r, _ := d631Run(t, d631With(d631All(t), map[string]string{"COMPOSER_SKIP_SCRIPTS": tc.events}))
		if row := findRow(t, r, "composer lifecycle scripts blocked"); row.Status != tc.want {
			t.Errorf("%+v", row)
		}
	}
}

func TestPipShellMismatch(t *testing.T) {
	s := d631All(t)
	s.files["/opt/python/bin/pip"] = "#!/bin/sh\n"
	r, ran := d631Run(t, d631With(s, map[string]string{"PATH": "/opt/python/bin:/usr/bin"}))
	if row := findRow(t, r, "pip native age gate"); row.Status != StatusWEAK || !strings.Contains(row.Detail, "python3 -m pip") {
		t.Errorf("%+v", row)
	}
	if _, ok := ran["pip"]; ok {
		t.Fatal("launched a second pip")
	}
}

func TestSeparatePipWithoutModule(t *testing.T) {
	s := d631All(t)
	s.tools["python3"] = map[string]string{}
	s.files["/usr/bin/pip3"] = "#!/bin/sh\n"
	r, ran := d631Run(t, s)
	for _, name := range []string{"pip native age gate", "pip source-build blocking"} {
		if row := findRow(t, r, name); row.Status != StatusWEAK || !strings.Contains(row.Detail, "pip3") {
			t.Errorf("%+v", row)
		}
	}
	if _, ok := ran["pip3"]; ok {
		t.Fatal("launched another pip")
	}
}

func TestProjectPythonTakesPrecedenceOverSeparatePip(t *testing.T) {
	s := d631All(t)
	s.files["/work/ws/node_modules/.bin/python3"] = "#!/bin/sh\n"
	s.files["/usr/bin/pip3"] = "#!/bin/sh\n"
	r, ran := d631Run(t, d631With(s, map[string]string{"PATH": "/work/ws/node_modules/.bin:/usr/bin"}))
	for _, name := range []string{"pip native age gate", "pip source-build blocking"} {
		if row := findRow(t, r, name); row.Status != StatusGAP || !strings.Contains(row.Detail, "project directory") {
			t.Errorf("%+v", row)
		}
	}
	for _, tool := range []string{"python3", "pip3"} {
		if _, ok := ran[tool]; ok {
			t.Errorf("launched %s", tool)
		}
	}
}
