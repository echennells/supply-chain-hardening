//go:build linux || darwin

package trust

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// PrivateGroup returns the user policy for uid, accepting group write on
// entries whose group is gid, when gid is that user's private group (decision
// 4): the group lists no member but the user, and no other account has it as
// its primary group. /etc/group and /etc/passwd are read through the trust
// walk. Accounts and groups known only to NSS (LDAP, sssd) are not seen; if
// the check fails for any reason the plain User(uid) policy comes back, with
// the reason.
func PrivateGroup(r *Resolver, uid, gid int) (Policy, error) {
	p := User(uid)
	if uid <= 0 || gid <= 0 {
		return p, errors.New("not a user with a group of its own")
	}
	passwd, err := readSmall(r, "/etc/passwd")
	if err != nil {
		return p, err
	}
	group, err := readSmall(r, "/etc/group")
	if err != nil {
		return p, err
	}
	users, err := records(passwd, 7)
	if err != nil {
		return p, fmt.Errorf("/etc/passwd: %v", err)
	}
	groups, err := records(group, 4)
	if err != nil {
		return p, fmt.Errorf("/etc/group: %v", err)
	}
	name := ""
	for _, f := range users {
		u, err1 := strconv.Atoi(f[2])
		g, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		if u == uid && name == "" {
			name = f[0]
		} else if g == gid && u != uid {
			return p, fmt.Errorf("group %d is also the primary group of %s", gid, strconv.Quote(f[0]))
		}
	}
	if name == "" {
		return p, fmt.Errorf("uid %d has no /etc/passwd entry", uid)
	}
	found := false
	for _, f := range groups {
		g, err := strconv.Atoi(f[2])
		if err != nil || g != gid {
			continue
		}
		found = true
		for _, m := range strings.Split(f[3], ",") {
			if m != "" && m != name {
				return p, fmt.Errorf("group %d lists another member", gid)
			}
		}
	}
	if !found {
		return p, fmt.Errorf("group %d has no /etc/group entry", gid)
	}
	p.upgGID = gid
	return p, nil
}

func readSmall(r *Resolver, path string) ([]byte, error) {
	h, err := r.OpenFile(path, Root())
	if err != nil {
		return nil, err
	}
	defer h.Close()
	const maxSmall = 16 << 20
	b, err := io.ReadAll(io.LimitReader(h.File(), maxSmall+1))
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read: %v", path, err)
	}
	if len(b) > maxSmall {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxSmall)
	}
	return b, nil
}

// records splits colon-separated lines with at least n fields; comments and
// short lines are skipped. A file it cannot read to the end (a line over 1
// MiB) is an error: an account after that line would go unseen (I-d).
func records(b []byte, n int) ([][]string, error) {
	var out [][]string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) >= n {
			out = append(out, f)
		}
	}
	return out, sc.Err()
}
