//go:build linux

package runhelper

// /etc/vettid-agent/<n>/varlink.json (AGENT-LINUX-CHECKER §8, "install
// writes the lists"): the Varlink sockets install judged when it wrote the
// unit's InaccessiblePaths=, the kept and the hidden, each with its answer.
// The note names no schema, so this one is (chosen; not in the spec):
//
//	{"v":1,"kept":[{"path":"/run/systemd/resolve/io.systemd.Resolve","interfaces":["io.systemd",...]}],
//	 "hidden":[{"path":"/run/systemd/userdb/io.systemd.DynamicUser","reason":"interface"}]}
//
// Only these bytes are accepted: the keys in this order, no white space,
// the paths clean, absolute and under /run/systemd, each list sorted by
// path, no path twice and none of the four exempt ones, each kept socket's
// interfaces sorted, all within the allowed five and including
// org.varlink.service, each hidden socket's
// reason one of the two words below. The helper reads the file once, at its
// start: the unit's list was made from it, and a file written later (by
// `install --upgrade`) is for the helper that the unit's next start gives.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/channel"
)

// VarlinkFileName is the file in a pairing's configuration folder.
const VarlinkFileName = "varlink.json"

const (
	// maxVarlinkFile bounds the file, for the reader and for the parser, so
	// that install can't write a file the helper would refuse (chosen; not in
	// the spec).
	maxVarlinkFile = 1 << 20
	// VarlinkFileMax is maxVarlinkFile, for install.
	VarlinkFileMax = maxVarlinkFile
	// maxVarlinkEntries bounds each list (chosen; not in the spec).
	maxVarlinkEntries = 4096
	// maxVarlinkInterfaces bounds one socket's interfaces (the allowed
	// five, with room).
	maxVarlinkInterfaces = 16
	// varlinkFileMode is the most the file's mode may hold: root's, 0644
	// (§8).
	varlinkFileMode = 0o644

	// A hidden socket's reason: it serves an interface outside the allowed
	// five, or it could not answer GetInfo in time.
	VarlinkReasonInterface = "interface"
	VarlinkReasonNoAnswer  = "no_answer"
)

// VarlinkSystemd is the folder whose sockets are judged (§8).
const VarlinkSystemd = "/run/systemd"

// allowedInterfaces are the interfaces a kept socket may serve, matched
// exactly (AGENT-LINUX-RUNTIME §6).
var allowedInterfaces = []string{"io.systemd", "io.systemd.Resolve", "io.systemd.UserDatabase", "io.systemd.service", "org.varlink.service"}

// exemptSockets are the four sockets under /run/systemd that are not
// Varlink and are never judged (§8).
var exemptSockets = SystemdSockets

// VarlinkKept is a socket that stays reachable, with the interfaces it
// answered.
type VarlinkKept struct {
	Path       string   `json:"path"`
	Interfaces []string `json:"interfaces"`
}

// VarlinkHidden is a socket the unit hides, with why.
type VarlinkHidden struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// VarlinkFile is varlink.json's content.
type VarlinkFile struct {
	V      int             `json:"v"`
	Kept   []VarlinkKept   `json:"kept"`
	Hidden []VarlinkHidden `json:"hidden"`
}

// Marshal is the file's bytes, as install writes them. The lists must be
// in order for the result to be one the helper accepts.
func (f VarlinkFile) Marshal() ([]byte, error) {
	if f.Kept == nil {
		f.Kept = []VarlinkKept{}
	}
	if f.Hidden == nil {
		f.Hidden = []VarlinkHidden{}
	}
	for i := range f.Kept {
		if f.Kept[i].Interfaces == nil {
			f.Kept[i].Interfaces = []string{}
		}
	}
	return json.Marshal(f)
}

var errBadVarlinkFile = errors.New("varlink.json is not as install writes it")

// ParseVarlinkFile reads varlink.json's bytes: canonical bytes only.
func ParseVarlinkFile(b []byte) (VarlinkFile, error) {
	var f VarlinkFile
	if len(b) > maxVarlinkFile {
		return VarlinkFile{}, errBadVarlinkFile
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return VarlinkFile{}, errBadVarlinkFile
	}
	canon, err := f.Marshal()
	if err != nil || !bytes.Equal(canon, b) {
		return VarlinkFile{}, errBadVarlinkFile
	}
	if f.V != 1 || len(f.Kept) > maxVarlinkEntries || len(f.Hidden) > maxVarlinkEntries {
		return VarlinkFile{}, errBadVarlinkFile
	}
	var paths []string
	for _, k := range f.Kept {
		if !listedPathOK(k.Path) || len(k.Interfaces) > maxVarlinkInterfaces || !slices.IsSorted(k.Interfaces) || !slices.Contains(k.Interfaces, "org.varlink.service") {
			return VarlinkFile{}, errBadVarlinkFile
		}
		for i, in := range k.Interfaces {
			if !slices.Contains(allowedInterfaces, in) || (i > 0 && k.Interfaces[i-1] == in) {
				return VarlinkFile{}, errBadVarlinkFile
			}
		}
		paths = append(paths, k.Path)
	}
	if !slices.IsSorted(paths) {
		return VarlinkFile{}, errBadVarlinkFile
	}
	hidden := make([]string, 0, len(f.Hidden))
	for _, h := range f.Hidden {
		if !listedPathOK(h.Path) || (h.Reason != VarlinkReasonInterface && h.Reason != VarlinkReasonNoAnswer) {
			return VarlinkFile{}, errBadVarlinkFile
		}
		hidden = append(hidden, h.Path)
	}
	if !slices.IsSorted(hidden) {
		return VarlinkFile{}, errBadVarlinkFile
	}
	all := append(slices.Clone(paths), hidden...)
	slices.Sort(all)
	if len(slices.Compact(slices.Clone(all))) != len(all) {
		return VarlinkFile{}, errBadVarlinkFile
	}
	return f, nil
}

// BadPath is the first socket path in f that the helper would not accept
// (not valid UTF-8, not a clean absolute path under /run/systemd or an exempt
// one, an interface outside the allowed five, an interface twice or more
// interfaces than the limit, no org.varlink.service, a reason that is not
// one of the two, a path out of order or twice), or "" when no
// one path is at fault. Install names it when it refuses a judging.
func (f VarlinkFile) BadPath() string {
	prev := ""
	seen := map[string]bool{}
	check := func(p string) bool {
		bad := !utf8.ValidString(p) || !listedPathOK(p) || seen[p]
		seen[p] = true
		return bad
	}
	for i, k := range f.Kept {
		if check(k.Path) || (i > 0 && k.Path < prev) || len(k.Interfaces) > maxVarlinkInterfaces || !slices.IsSorted(k.Interfaces) || !slices.Contains(k.Interfaces, "org.varlink.service") ||
			len(slices.Compact(slices.Clone(k.Interfaces))) != len(k.Interfaces) ||
			slices.ContainsFunc(k.Interfaces, func(in string) bool { return !slices.Contains(allowedInterfaces, in) }) {
			return k.Path
		}
		prev = k.Path
	}
	prev = ""
	for i, h := range f.Hidden {
		if check(h.Path) || (i > 0 && h.Path < prev) || (h.Reason != VarlinkReasonInterface && h.Reason != VarlinkReasonNoAnswer) {
			return h.Path
		}
		prev = h.Path
	}
	return ""
}

// listedPathOK says whether p can be on a list: clean, absolute, under
// /run/systemd, and not one of the four exempt paths.
func listedPathOK(p string) bool { return listedPathUnder(VarlinkSystemd, p) }

// listedPathUnder is listedPathOK for the folder dir that is judged
// (VarlinkSystemd outside the tests).
func listedPathUnder(dir, p string) bool {
	return path.IsAbs(p) && path.Clean(p) == p && strings.HasPrefix(p, dir+"/") &&
		!slices.Contains(exemptSockets, p) && !strings.ContainsRune(p, 0) && len(p) <= 4096
}

// VarlinkState is what the helper found of the file at its start.
type VarlinkState int

const (
	VarlinkAbsent  VarlinkState = iota // no file: judging is off (the runtest build only)
	VarlinkValid                       // read and valid: judging is on
	VarlinkBad                         // there, but invalid, unreadable, not root's, or open to writing
	VarlinkMissing                     // no file: not checked, every run and proxy refused
)

// ReadVarlinkFile reads pairing n's varlink.json as service.json is read
// (a regular file, not a link, root's, no group or other write, in folders
// root's with no group or other write all the way up).
func ReadVarlinkFile(n string) (VarlinkFile, VarlinkState) {
	return readVarlinkFileAt(path.Join(channel.ConfigDir(n), VarlinkFileName), 0, true)
}

func readVarlinkFileAt(p string, uid uint32, walk bool) (VarlinkFile, VarlinkState) {
	b, err := channel.ReadRootFileAs(p, uid, walk, varlinkFileMode, maxVarlinkFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return VarlinkFile{}, VarlinkAbsent
	case err != nil:
		return VarlinkFile{}, VarlinkBad
	}
	f, err := ParseVarlinkFile(b)
	if err != nil {
		return VarlinkFile{}, VarlinkBad
	}
	return f, VarlinkValid
}

// JudgeVarlink judges every socket under dir as the helper does (§8: every
// socket except the four exempt ones, by what it serves, with GetInfo in at
// most wait) and returns the file install writes from the answers: the
// socket that serves only allowed interfaces is kept with them, any other,
// and one that can't answer, is hidden. systemd's own private socket and
// the empty nodes under inaccessible/ are not Varlink and are left out
// (chosen; not in the spec: the helper hides the first by its own rule, and
// the second are what the hidden paths are replaced with). The install part
// calls it with VarlinkSystemd; the root tests build their files with it.
//
// A socket whose name is not valid UTF-8 is an error too: JSON would change
// the name, and the file would list another socket than the one judged.
//
// A folder that was not seen whole (a bound passed, a folder that can't be
// read) is an error: a list made from part of it would be published as
// complete.
func JudgeVarlink(dir string, exempt []string, wait time.Duration) (VarlinkFile, error) {
	if exempt == nil {
		exempt = exemptSockets
	}
	f := VarlinkFile{V: 1, Kept: []VarlinkKept{}, Hidden: []VarlinkHidden{}}
	_, socks, ok := walkSocketTree(dir)
	if !ok {
		return VarlinkFile{}, errIncompleteWalk
	}
	slices.Sort(socks)
	for _, p := range socks {
		if slices.Contains(exempt, p) || p == path.Join(dir, "private") || strings.HasPrefix(p, path.Join(dir, "inaccessible")+"/") {
			continue
		}
		// A path that is not UTF-8 can't be written into the file as it is
		// (JSON would change it), so the list would name another socket.
		if !utf8.ValidString(p) {
			return VarlinkFile{}, fmt.Errorf("the socket %q: %w", p, errBadSocketName)
		}
		if !listedPathUnder(dir, p) {
			continue
		}
		// What the unit's tmpfs covers is not there for the helper, so it is
		// on no list: only the resolver's folder is judged (a kept socket is
		// bound back, a hidden one is left out).
		if !underResolve(dir, p) {
			continue
		}
		ifs, _, err := varlinkInterfaces(p, wait)
		switch {
		case err != nil:
			f.Hidden = append(f.Hidden, VarlinkHidden{Path: p, Reason: VarlinkReasonNoAnswer})
		case !allAllowed(ifs):
			f.Hidden = append(f.Hidden, VarlinkHidden{Path: p, Reason: VarlinkReasonInterface})
		default:
			ifs = slices.Compact(slices.Sorted(slices.Values(ifs)))
			f.Kept = append(f.Kept, VarlinkKept{Path: p, Interfaces: ifs})
		}
	}
	return f, nil
}

var errBadSocketName = errors.New("a socket name is not valid UTF-8")

var errIncompleteWalk = errors.New("the sockets could not all be listed")
