//go:build linux || darwin || windows

package verify

import "slices"

// A neutral-directory probe establishes a default. Keep each additional
// reason once, even if an earlier assessment already limits the grade.
// A warning cannot displace a definite gap or change its class.
// StatusOK adds context about an inactive setting without changing a grade.
// addToGap adds a reason to a row that is a gap already, and to no other.
func (c *runCtx) addToGap(name, why string) {
	if slices.ContainsFunc(c.report.Rows, func(r Row) bool { return r.Protection == name && r.Status == StatusGAP }) {
		c.limitGate(name, StatusGAP, why)
	}
}

func (c *runCtx) limitGate(name, status, why string) {
	why = sanitizeText(why)
	for i := range c.report.Rows {
		row := &c.report.Rows[i]
		if row.Protection != name || row.Status == StatusNA {
			continue
		}
		meta := &c.report.meta[i]
		hadGap := row.Status == StatusGAP
		if status == StatusGAP && !hadGap {
			row.Status = StatusGAP
			meta.class = ClassConfig
		} else if row.Status == StatusOK && status != StatusOK {
			row.Status = StatusWEAK
		}
		if why == "" || why == row.Detail || slices.Contains(meta.limits, why) {
			continue
		}
		meta.limits = append(meta.limits, why)
		switch {
		case row.Detail == "":
			row.Detail = why
		case hadGap || status == StatusOK:
			row.Detail += "; " + why
		default:
			row.Detail = why + "; " + row.Detail
		}
	}
}
