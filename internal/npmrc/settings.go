package npmrc

import "strings"

// Setting is one top-level assignment of an npmrc.
type Setting struct {
	Line       int
	Key, Value string
	List       bool // written key[]=value
}

// Settings returns the top-level assignments of an npmrc in file order, with
// keys and values decoded as npm's ini reader does. "key[]" is returned as
// key. ${VAR} is left as it is. A value nested too deeply to decode is
// returned undecoded.
func Settings(data []byte) []Setting {
	var out []Setting
	for i, line := range strings.Split(strings.TrimPrefix(string(data), bom), "\n") {
		for _, raw := range strings.Split(line, "\r") {
			seg := decodeUTF8(raw)
			if t := jsTrim(seg); t == "" || t[0] == '#' || t[0] == ';' {
				continue
			}
			if isIniSectionHeader(seg) {
				return out
			}
			k, v, assigned := strings.Cut(seg, "=")
			if !assigned {
				v = "true"
			}
			key, list := strings.CutSuffix(decodeKeyForScan(k), "[]")
			s := Setting{Line: i + 1, Key: key, Value: v, List: list}
			if d, ok := decodeIniValue(v); ok {
				s.Value = d
			}
			out = append(out, s)
		}
	}
	return out
}
