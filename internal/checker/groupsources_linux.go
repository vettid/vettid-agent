//go:build linux

package checker

// Group sources (AGENT-LINUX-RUNTIME §11.4, "Group sources"). The static
// build reads only /etc/passwd and /etc/group, while polkitd resolves groups
// through glibc over every source of nsswitch.conf. So the subgid scan and
// both held-groups scans first prove that /etc/group is the only source of
// memberships: ReadGroupSources is the one function that does it, and
// aroundGroupSources reads it before and after a scan, as the rules files
// are read.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/readlog"
)

// The paths the rule reads, below the root (production: "").
const (
	nsswitchRel   = "/etc/nsswitch.conf"
	runUserdbRel  = "/run/systemd/userdb"
	sssConfRel    = "/etc/sssd/sssd.conf"
	sssConfDRel   = "/etc/sssd/conf.d"
	sssCacheRel   = "/var/lib/sss/mc"
	sssNSSPipeRel = "/var/lib/sss/pipes/nss"
	maxNsswitch   = 1 << 20
)

var (
	// userdbRecordSuffixes are the records that make a folder refuse.
	userdbRecordSuffixes = []string{".group", ".membership", ".user"}
	// userdbServices are the only entries of /run/systemd/userdb/ that pass
	// (chosen as to the list; the reasons are in §11.4).
	userdbServices = map[string]bool{
		"io.systemd.DynamicUser": true, "io.systemd.Machine": true, "io.systemd.Home": true,
		"io.systemd.Multiplexer": true, "io.systemd.NamespaceResource": true,
		"org.gnome.DisplayManager": true,
		"io.systemd.DropIn":        true, "io.systemd.NameServiceSwitch": true,
	}
	nscdSockets = []string{"/run/nscd/socket", "/var/run/nscd/socket"}
)

// lstatEntry and readlinkEntry identify an entry of /run/systemd/userdb/
// (tests change them).
var (
	lstatEntry    = os.Lstat
	readlinkEntry = os.Readlink
)

// The details of a refusal that is about the folder of systemd's userdb
// sockets and not about a source (AGENT-LINUX-RUNTIME §11.4, "Group
// sources"): the run helper reads a view of the folder, and the member's text
// for these says to try again.
const (
	// DetailUserdbViewMissing: the view's folder, or the folder the unit
	// binds into it, is not there.
	DetailUserdbViewMissing = "systemd:userdb_view_missing"
	// DetailUserdbViewUnsafe: the view's folder is not a folder, is not
	// root's with mode 0700, or holds a userdb folder that is not root's or
	// that others can write, or it could not be looked at.
	DetailUserdbViewUnsafe = "systemd:userdb_view_unsafe"
	// DetailUserdbNoDynamicUser: the userdb folder does not list
	// io.systemd.DynamicUser, which PID 1 always serves, so what was read is
	// not the folder as it is (an empty or partial view).
	DetailUserdbNoDynamicUser = "systemd:userdb_no_dynamicuser"
)

// dynamicUserService is the service PID 1 serves from early boot on.
const dynamicUserService = "io.systemd.DynamicUser"

// UserdbViewDetail says whether a refusal's detail is one of the three
// above.
func UserdbViewDetail(d string) bool {
	return d == DetailUserdbViewMissing || d == DetailUserdbViewUnsafe || d == DetailUserdbNoDynamicUser
}

// viewRootUID is the owner a view must have (a test changes it).
var viewRootUID uint32

// checkUserdbView judges the view of /run/systemd/userdb the run helper's
// unit makes (§11.4): userdb is <view folder>/userdb, a bind of the real
// folder. The view folder must be root's and 0700, and the bind a folder that
// is root's and not writable by others. It reads by lstat only, opens
// nothing, and never falls back to the real folder.
func checkUserdbView(userdb string) string {
	for _, c := range []struct {
		p    string
		mode uint32 // exact permission bits, or 0 for "no group or other write"
	}{{path.Dir(userdb), 0o700}, {userdb, 0}} {
		readlog.Entry(c.p)
		var st unix.Stat_t
		if err := unix.Lstat(c.p, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return DetailUserdbViewMissing
			}
			return DetailUserdbViewUnsafe
		}
		perm := st.Mode & 0o7777
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != viewRootUID ||
			(c.mode != 0 && perm != c.mode) || (c.mode == 0 && perm&0o022 != 0) {
			return DetailUserdbViewUnsafe
		}
	}
	return ""
}

// multiplexer is the service the links io.systemd.DropIn and
// io.systemd.NameServiceSwitch point to, in the same folder.
const multiplexer = "io.systemd.Multiplexer"

// GroupSources is what one reading of the group sources found.
type GroupSources struct {
	// Refuse says the rule refuses (the code is groups_source).
	Refuse bool
	// Detail is `<source>` or `<source>:<path>` in SafeDetail's alphabet,
	// "" when the refusal has nothing to name (and for a pass).
	Detail string
	// Digest covers what decides, not a raw listing: nsswitch.conf's
	// content; the sorted names of the unlisted entries of
	// /run/systemd/userdb/ and whether one could not be identified; the
	// sorted record names of the five userdb folders; and whether each
	// sssd path and nscd socket is present. It is recorded for the run helper's
	// comparison at each run start, which isn't wired yet. It is made whether or not the rule refuses.
	Digest string
}

// aroundGroupSources reads the sources, runs scan if they pass, and reads
// them again: the second reading refusing is a refusal, and a different
// digest is changed (the caller says "could not check"). A refusal means
// scan did not run (first reading) or its answer is not to be used.
func aroundGroupSources(root, userdb string, scan func()) (gs GroupSources, changed bool) {
	first := ReadGroupSources(root, userdb)
	if first.Refuse {
		return first, false
	}
	scan()
	second := ReadGroupSources(root, userdb)
	if second.Refuse {
		return second, false
	}
	return first, second.Digest != first.Digest
}

// ReadGroupSources reads the system under root ("" is the real one).
//
// userdb is the folder of systemd's userdb sockets: "" is the real one,
// root + /run/systemd/userdb, which the checker and the policy check read.
// The run helper's unit hides /run/systemd and binds the real folder, read
// only, into a view only the helper can read, <view>/userdb, and gives that
// path. The folder is read by names, lstat and readlink only (nothing in it
// is connected to), and with a view that is not there, or not root's and
// 0700, the reading refuses when systemd is named, with no fall back to the
// real folder. Whatever the folder, the paths in Detail are the real ones
// and the digest holds names only, so the readings of the three callers agree
// when the folders hold the same entries.
func ReadGroupSources(root, userdb string) GroupSources {
	var gs GroupSources
	var dig strings.Builder
	refuse := func(detail string) {
		if !gs.Refuse {
			gs.Refuse, gs.Detail = true, SafeDetail(detail)
		}
	}
	line := func(k, v string) { dig.WriteString(k + "=" + v + "\n") }
	dig.WriteString("vettid-agent group sources 1\n")

	// A view that is given is judged before anything else, and a bad one
	// refuses whatever nsswitch.conf names: the helper's unit makes it, so a
	// view that is not there, or not root's and 0700, means the unit is not
	// the one the helper expects (the same refusal with no systemd in the
	// file as with it). The first detail is kept, so it is this one.
	dir, viewBad := root+runUserdbRel, ""
	if userdb != "" {
		dir, viewBad = userdb, checkUserdbView(userdb)
		if viewBad != "" {
			refuse(viewBad)
		}
	}

	// nsswitch.conf: the three lines, and what they name.
	var systemd, sss bool
	b, err := readRegularFile(root+nsswitchRel, maxNsswitch)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		line("nsswitch", "absent")
		refuse("")
	case err != nil:
		line("nsswitch", "unread")
		refuse("")
	default:
		s := sha256.Sum256(b)
		line("nsswitch", hex.EncodeToString(s[:]))
		systemd, sss = judgeNsswitch(b, refuse)
	}

	// nscd answers before any source.
	for _, p := range nscdSockets {
		st := presence(root + p)
		line("nscd:"+p, st)
		if st != "-" {
			refuse("nscd:" + p)
		}
	}

	// systemd's drop-in records and homed's identities, whatever
	// nsswitch.conf names (for the digest).
	folders := append(append([]string{}, userdbFolders...), homedFolder)
	for _, d := range folders {
		suffixes := userdbRecordSuffixes
		if d == homedFolder {
			suffixes = []string{homedRecordSuffix}
		}
		names, err := groupDirNames(root + d)
		var recs []string
		for _, n := range names {
			for _, suf := range suffixes {
				if strings.HasSuffix(n, suf) {
					recs = append(recs, n)
					break
				}
			}
		}
		if err != nil {
			line("records:"+d, "?")
			if systemd {
				refuse("systemd:" + d)
			}
			continue
		}
		line("records:"+d, quoteAll(recs))
		if systemd && len(recs) > 0 {
			refuse("systemd:" + d + "/" + recs[0])
		}
	}

	// The services listening for systemd's userdb.
	var names []string
	err = nil
	if viewBad == "" {
		names, err = groupDirNames(dir)
	}
	var unlisted []string
	unidentified := err != nil
	for _, n := range names {
		if !entryIdentified(dir, n) {
			unidentified = true
		}
		if !userdbServices[n] {
			unlisted = append(unlisted, n)
		}
	}
	line("userdb-unlisted", quoteAll(unlisted))
	line("userdb-unidentified", strconv.FormatBool(unidentified))
	if systemd {
		switch {
		case len(unlisted) > 0:
			refuse("systemd:" + runUserdbRel + "/" + unlisted[0])
		case unidentified:
			refuse("systemd:" + runUserdbRel)
		case !sawSocket(dir, dynamicUserService, names):
			refuse(DetailUserdbNoDynamicUser)
		}
	}

	// sssd's configuration, memory cache and pipe. A folder counts as present
	// when it holds something: absent and empty both pass.
	for _, p := range []string{sssConfRel, sssConfDRel, sssCacheRel, sssNSSPipeRel} {
		st, first := presence(root+p), ""
		if p == sssConfDRel || p == sssCacheRel {
			names, err := groupDirNames(root + p)
			switch {
			case err != nil:
				st = "?"
			case len(names) > 0:
				st, first = "+", "/"+names[0]
			default:
				st = "-"
			}
		}
		line("sss:"+p, st)
		if sss && st != "-" {
			refuse("sss:" + p + first)
		}
	}

	sum := sha256.Sum256([]byte(dig.String()))
	gs.Digest = hex.EncodeToString(sum[:])
	return gs
}

// sawSocket says whether name is listed in names and was a socket when it was
// looked at: an entry that is listed but gone, or not a socket, at the lstat
// does not count as there (PID 1's io.systemd.DynamicUser is always a socket).
func sawSocket(dir, name string, names []string) bool {
	if !slices.Contains(names, name) {
		return false
	}
	readlog.Entry(dir + "/" + name)
	fi, err := lstatEntry(dir + "/" + name)
	return err == nil && fi.Mode()&fs.ModeSocket != 0
}

// entryIdentified says whether an entry of /run/systemd/userdb/ is what its
// name says: a listed service is a socket, except the two links, which may
// be a link to the Multiplexer in the same folder. An entry that is gone
// (a race) counts as identified; any other error does not. Unlisted entries
// are refused by name, so only their lstat must work.
func entryIdentified(dir, n string) bool {
	readlog.Entry(dir + "/" + n)
	fi, err := lstatEntry(dir + "/" + n)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	if !userdbServices[n] || fi.Mode()&fs.ModeSocket != 0 {
		return true
	}
	if n != "io.systemd.DropIn" && n != "io.systemd.NameServiceSwitch" || fi.Mode()&fs.ModeSymlink == 0 {
		return false
	}
	t, err := readlinkEntry(dir + "/" + n)
	return err == nil && (t == multiplexer || t == runUserdbRel+"/"+multiplexer)
}

// presence is "-" for a path that does not exist, "+" for one that does and
// "?" for any other answer: an error counts as present.
func presence(p string) string {
	readlog.Entry(p)
	_, err := os.Lstat(p)
	switch {
	case err == nil:
		return "+"
	case errors.Is(err, fs.ErrNotExist):
		return "-"
	}
	return "?"
}

// maxGroupEntries is the most entries of one folder the rule reads (chosen;
// not in the spec): more refuses, as an error.
var maxGroupEntries = 4096

var errTooMany = errors.New("too many entries")

// readRegularFile reads a file of at most limit bytes, following links,
// without blocking: it is opened with O_NONBLOCK and must be a regular file
// (a FIFO or a device is an error, never a hang). Of a chain of links the
// first link and the final file are noted (readlog.FollowFile), not each step.
func readRegularFile(p string, limit int64) ([]byte, error) {
	readlog.FollowFile(p)
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("unreadable or too long")
	}
	return b, nil
}

// groupDirNames lists a folder in name order; one that is absent is empty, and
// any other error is an error. It is opened as a folder without blocking and
// read in batches, up to maxGroupEntries (more is an error).
func groupDirNames(p string) ([]string, error) {
	readlog.Dir(p)
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var out []string
	for {
		names, err := f.Readdirnames(256)
		out = append(out, names...)
		if len(out) > maxGroupEntries {
			return nil, errTooMany
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func quoteAll(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = strconv.Quote(s)
	}
	return strings.Join(q, " ")
}

// nssEntry is a word of a nsswitch.conf line with the action in brackets that
// follows it ("" for none).
type nssEntry struct {
	word, act string
	hasAct    bool
}

// parseNssLine reads the value of a line: words and `[...]` actions.
func parseNssLine(v string) ([]nssEntry, bool) {
	var out []nssEntry
	for i := 0; i < len(v); {
		switch c := v[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '[':
			j := strings.IndexByte(v[i:], ']')
			if j < 0 || len(out) == 0 || out[len(out)-1].hasAct {
				return nil, false // unclosed, first, or a second in a row
			}
			out[len(out)-1].act, out[len(out)-1].hasAct = v[i+1:i+j], true
			i += j + 1
		default:
			j := i
			for j < len(v) && v[j] != ' ' && v[j] != '\t' && v[j] != '[' {
				j++
			}
			out = append(out, nssEntry{word: v[i:j]})
			i = j
		}
	}
	return out, true
}

// actionWellFormed says whether one bracket parses the way glibc's does
// (`status=action` clauses, a status possibly negated with "!"): glibc rejects
// the whole file when one doesn't. Which brackets the three lines may hold is
// judgeNsswitch's closed list.
func actionWellFormed(act string) bool {
	f := strings.Fields(act)
	if len(f) == 0 {
		return false
	}
	for _, a := range f {
		st, action, found := strings.Cut(strings.ToLower(a), "=")
		switch strings.TrimPrefix(st, "!") {
		case "success", "notfound", "unavail", "tryagain":
		default:
			return false
		}
		switch action {
		case "return", "continue", "merge":
		default:
			return false
		}
		if !found {
			return false
		}
	}
	return true
}

// judgeNsswitch applies the rule to the `group:`, `initgroups:` and
// `passwd:` lines of a nsswitch.conf and says which of systemd and sss they
// name. A missing `group:` or `passwd:` line and a database twice refuse. The
// value of each of the three is a closed list of forms (§11.4 "Group
// sources"), and anything else refuses:
//   - `passwd:` is files, then systemd and sss, each at most once, in any
//     order, with no bracket at all;
//   - `group:` and `initgroups:` are the same, and each word may be followed by
//     the one bracket [SUCCESS=merge] (any case), which keeps a hit and goes
//     on, as the stock Fedora and authselect files have it after files and
//     after the last word. Every other status or action, a "!", a continue or
//     a return, several clauses in one bracket and a word twice refuse.
//
// A bracket that doesn't parse on any line also refuses (glibc rejects the
// whole file), a NUL anywhere, and, outside a comment, any byte but a tab and
// 0x20-0x7e (glibc takes every isspace byte for white space; the rule doesn't
// follow it further).
func judgeNsswitch(b []byte, refuse func(string)) (systemd, sss bool) {
	lines := map[string][]nssEntry{}
	bad := bytes.IndexByte(b, 0) >= 0
	// glibc never joins lines (a trailing backslash is a word, which refuses),
	// takes a "#" for a comment only at the start of a line (after any
	// isspace byte), ends the database's name at a space, a tab or a colon,
	// and matches it case-sensitively (process_line).
	ls := strings.Split(string(b), "\n")
	for n, l := range ls {
		if strings.HasPrefix(strings.TrimLeft(l, " \t\v\f\r"), "#") {
			continue // a comment is a whole line only: a "#" later in a line is a word
		}
		if n == len(ls)-1 && strings.TrimLeft(l, " \t\v\f\r") != "" {
			bad = true // a last line with no newline (glibc may skip it) that isn't a comment or blank
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
				bad = true
			}
		}
		l = strings.TrimLeft(l, " \t")
		end := strings.IndexAny(l, " \t:")
		if end < 0 {
			end = len(l)
		}
		db, v := l[:end], strings.TrimLeft(l[end:], " \t")
		v = strings.TrimPrefix(v, ":")
		es, ok := parseNssLine(v)
		if !ok {
			bad = true // a bracket that doesn't close, or comes first or twice
		}
		for _, e := range es {
			if e.hasAct && !actionWellFormed(e.act) {
				bad = true // glibc rejects the whole file
			}
		}
		if db != "group" && db != "initgroups" && db != "passwd" {
			continue
		}
		if _, again := lines[db]; again || len(es) == 0 {
			bad = true // twice, or no words
		}
		lines[db] = es
	}
	if bad || lines["group"] == nil || lines["passwd"] == nil {
		refuse("")
	}
	for _, db := range []string{"group", "initgroups", "passwd"} {
		// files comes first, so that the member's local groups are never
		// behind another source (and passwd's first source gives the
		// primary group).
		if l := lines[db]; len(l) > 0 && l[0].word != "files" {
			refuse(l[0].word)
		}
		seen := map[string]bool{}
		for _, e := range lines[db] {
			switch e.word {
			case "files":
			case "systemd":
				systemd = true
			case "sss":
				sss = true
			default:
				refuse(e.word)
			}
			if seen[e.word] {
				refuse(e.word) // a word twice
			}
			seen[e.word] = true
			// The only action is [SUCCESS=merge], on group and initgroups.
			if e.hasAct && (db == "passwd" || !strings.EqualFold(e.act, "success=merge")) {
				refuse("")
			}
		}
	}
	return systemd, sss
}
