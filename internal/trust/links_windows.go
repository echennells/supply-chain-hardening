package trust

import (
	filepath "path"
	"strings"

	unix "github.com/echennells/supply-chain-hardening/internal/sys"
)

// ownWay: Windows does not go on from the folder where a link lies, but from the
// text of the path (MEASURED). A relative link behind a junction starts from the
// name of the junction, one behind a symbolic link to a folder from the name
// where that leads, and ".." goes up in that text. Its links also have access
// lists: whoever can write one can lead it elsewhere.
const ownWay = true

// route holds what the walk needs for that beside its stack.
type route struct {
	base   frame // where the text of the frames begins: the start of the walk, or the root
	atRoot bool
	ends   []arrival
}

// arrival is the end of the way through a junction: when left names are left,
// the folder has the junction's own name again.
type arrival struct {
	left   int
	base   frame
	atRoot bool
	text   string
}

func (w *route) arrived(stack []frame, left int) {
	for n := len(w.ends) - 1; n >= 0 && w.ends[n].left >= left; n-- {
		e := w.ends[n]
		w.base, w.atRoot, w.ends = e.base, e.atRoot, w.ends[:n]
		stack[len(stack)-1].text = e.text
	}
}

// follow goes on from the link c to target, with the names in rest to come
// after it. It returns the new stack, and closes what is no longer in it.
func (w *route) follow(r *Resolver, stack []frame, c, target string, link Info, rest []string) ([]frame, []string, error) {
	cur := stack[len(stack)-1]
	path, text := join(cur.path, c), cur.text+"/"+c
	if link.Mode&unix.JunctionBit != 0 {
		if fd, is, err := unix.OpenVolume(target); is {
			if err != nil {
				return stack, nil, lookupError(path, err)
			}
			return append(stack, frame{fd: fd, path: path, text: text, own: true, walkOnly: true}), rest, nil
		}
		w.ends = append(w.ends, arrival{len(rest), w.base, w.atRoot, text})
	}
	from := ""
	switch {
	case strings.HasPrefix(target, "/"):
		root, err := r.rootFrame()
		if err != nil {
			return stack, nil, err
		}
		w.base, w.atRoot, from = root, true, target
	case strings.HasPrefix(target, `\`) && !w.atRoot:
		return stack, nil, failed(path, "is a link to the top of a drive, which is not known here", nil)
	case strings.HasPrefix(target, `\`):
		drive, _ := topOf(cur.text)
		from = drive + filepath.Clean(strings.ReplaceAll(target, `\`, "/"))
	default:
		drive, below := "", cur.text
		if w.atRoot {
			if drive, below = topOf(below); drive != "" {
				drive += "/"
			}
		}
		if from = filepath.Clean("." + below + "/" + target); from == ".." || strings.HasPrefix(from, "../") {
			if drive != "" {
				return stack, nil, failed(path, "is a link that Windows cannot follow", unix.ENOENT) // MEASURED
			}
			return stack, nil, failed(path, "a \"..\" here would leave the starting directory", nil)
		}
		from = drive + from
	}
	for _, f := range stack {
		if f.own {
			unix.Close(f.fd)
		}
	}
	w.base.text = ""
	return []frame{w.base}, append(strings.Split(from, "/"), rest...), nil
}

// topOf cuts a text after its drive or volume, which is its first name.
func topOf(text string) (top, below string) {
	name, _, _ := strings.Cut(strings.TrimPrefix(text, "/"), "/")
	if !unix.Top(name) {
		return "", text
	}
	return text[:1+len(name)], text[1+len(name):]
}

// inProgramsFolder: Windows looks for the libraries of a program beside it, or
// beside the link by which it was started. So nobody else may add a file there.
func inProgramsFolder(name string) bool { return unix.Program(name) }

// tooLong: a name has up to 255 units of UTF-16.
func tooLong(name string) bool {
	n := 0
	for _, c := range name {
		n++
		if c > 0xffff {
			n++
		}
	}
	return n > 255
}
