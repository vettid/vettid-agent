//go:build linux

package channel

// The accounts check (AGENT-LINUX-RUNTIME §2 "The accounts kept apart",
// §4 "The accounts check"): at each start the service reads the
// configuration and the local account databases and refuses runs and
// proxies if the three accounts of a pairing are not kept apart from the
// member and from an administrator. The local databases are read
// directly: the builds are static and read no other source (§1).

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Reason is why the accounts check failed: a fixed word, safe to log.
type Reason string

// The reasons, one per check (the texts are the service's).
const (
	ReasonAccountMissing    Reason = "account_missing"        // an account or the member's group is not in the local databases, has another uid than the configuration's, or the connector's primary group is not its own
	ReasonMemberIsRoot      Reason = "member_is_root"         // the member's uid is 0
	ReasonConnectorIsMember Reason = "connector_is_member"    // the connector's account is the member's or root's
	ReasonRunnerIsMember    Reason = "runner_is_member"       // a runner's account is the member's or root's
	ReasonRunnersNotApart   Reason = "runners_not_apart"      // the runners' uids are not two distinct uids other than the connector's
	ReasonConnectorAdmin    Reason = "connector_admin"        // the connector's account is in an administrator's group
	ReasonRunnerAdmin       Reason = "runner_admin"           // a runner's account is in an administrator's group
	ReasonRunnerGrouped     Reason = "runner_grouped"         // a runner is in the connector's group or the member's
	ReasonConnectorInMember Reason = "connector_in_member"    // the connector's account is in the member's group
	ReasonMemberInConnector Reason = "member_in_connector"    // the member is in the connector's group
	ReasonRunnerGroupShared Reason = "runner_group_shared"    // a runner's own group has a member, or is another user's primary group
	ReasonAccountAliased    Reason = "account_aliased"        // the member's, the connector's or a runner's uid has more than one entry in the user database, or one of the pairing's own names is in a database twice
	ReasonServiceGroups     Reason = "service_groups"         // the service itself holds a group other than the connector's own
	ReasonConnectorGroup    Reason = "connector_group_shared" // the connector's own group has a listed member, or is another user's primary group (chosen; not in the spec)
	ReasonMemberGroup       Reason = "member_group_shared"    // the member group lists a user other than the member, or is another user's primary group (AGENT-LINUX-RUNTIME §2: it holds only the member)
)

// AccountsError is a failed accounts check.
type AccountsError struct{ Reason Reason }

func (e *AccountsError) Error() string { return "the accounts check failed: " + string(e.Reason) }

// Files the checks read; tests replace them.
var (
	passwdPath = "/etc/passwd"
	groupPath  = "/etc/group"
)

// maxDBLine bounds a line of the user or group database: a group of many
// members has a long line, and a line past the bound fails the check
// closed rather than being cut.
const maxDBLine = 1 << 20

type pwEntry struct {
	name     string
	uid, gid uint32
	home     string
}

type grEntry struct {
	name    string
	gid     uint32
	members []string
}

// accountDB is the local user and group databases.
type accountDB struct {
	users  []pwEntry
	groups []grEntry
}

func parseUint32(s string) (uint32, bool) {
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}

// passwdFields and groupFields are the field counts of a line of the
// user and the group database.
const (
	passwdFields = 7
	groupFields  = 4
)

// plain reports whether s has no white space around it: a name or a group
// member that has some is a different name to the files' own readers and
// to this check, so the database is refused as a whole.
func plain(s string) bool { return strings.TrimSpace(s) == s }

// parseAccountDB reads passwd and group lines. A line that does not
// parse is an error: a database that can't be read as a whole is not
// judged (the check fails closed). Every line has all its fields (7 for
// passwd, 4 for group), and a name or a member has no white space around
// it. A line of NIS compat ("+" or "-") is refused whether or not it
// carries a uid: the build reads no NIS (AGENT-LINUX-RUNTIME §1), and a
// stock local database has none (chosen; not in the spec). A NUL byte in
// a line refuses the database too: the C readers stop a line at it, so
// they would read another account than this check does (chosen; not in
// the spec).
func parseAccountDB(passwd, group io.Reader) (*accountDB, error) {
	db := &accountDB{}
	errUser := errors.New("a line of the user database does not parse")
	errGroup := errors.New("a line of the group database does not parse")
	sc := bufio.NewScanner(passwd)
	sc.Buffer(nil, maxDBLine)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") || strings.IndexByte(l, 0) >= 0 {
			return nil, errUser
		}
		f := strings.Split(l, ":")
		if len(f) != passwdFields || f[0] == "" || !plain(f[0]) {
			return nil, errUser
		}
		uid, ok1 := parseUint32(f[2])
		gid, ok2 := parseUint32(f[3])
		if !ok1 || !ok2 {
			return nil, errUser
		}
		db.users = append(db.users, pwEntry{name: f[0], uid: uid, gid: gid, home: f[5]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sc = bufio.NewScanner(group)
	sc.Buffer(nil, maxDBLine)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") || strings.IndexByte(l, 0) >= 0 {
			return nil, errGroup
		}
		f := strings.Split(l, ":")
		if len(f) != groupFields || f[0] == "" || !plain(f[0]) {
			return nil, errGroup
		}
		gid, ok := parseUint32(f[2])
		if !ok {
			return nil, errGroup
		}
		var members []string
		if f[3] != "" {
			members = strings.Split(f[3], ",")
			if slices.ContainsFunc(members, func(m string) bool { return !plain(m) }) {
				return nil, errGroup
			}
		}
		db.groups = append(db.groups, grEntry{name: f[0], gid: gid, members: members})
	}
	return db, sc.Err()
}

func readAccountDB() (*accountDB, error) {
	p, err := openRegular(passwdPath)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	g, err := openRegular(groupPath)
	if err != nil {
		return nil, err
	}
	defer g.Close()
	return parseAccountDB(p, g)
}

// openRegular opens an account file without following a link at the end and
// without blocking on a FIFO, and only a regular file is returned (an error
// otherwise), so that a file placed there by someone who could replace it is
// not read as the database.
func openRegular(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		f.Close()
		return nil, errors.New("an account file is not a regular file")
	}
	return f, nil
}

func (db *accountDB) userNamed(name string) (pwEntry, bool) {
	for _, u := range db.users {
		if u.name == name {
			return u, true
		}
	}
	return pwEntry{}, false
}

func (db *accountDB) userWithUID(uid uint32) (pwEntry, bool) {
	for _, u := range db.users {
		if u.uid == uid {
			return u, true
		}
	}
	return pwEntry{}, false
}

func (db *accountDB) groupNamed(name string) (grEntry, bool) {
	for _, g := range db.groups {
		if g.name == name {
			return g, true
		}
	}
	return grEntry{}, false
}

// gids are the groups user u is in: its primary group and every group
// that lists it.
func (db *accountDB) gids(u pwEntry) []uint32 {
	ids := []uint32{u.gid}
	for _, g := range db.groups {
		if slices.Contains(g.members, u.name) {
			ids = append(ids, g.gid)
		}
	}
	return ids
}

// inGroup reports whether u is in the group gid.
func (db *accountDB) inGroup(u pwEntry, gid uint32) bool { return slices.Contains(db.gids(u), gid) }

// serviceAdminGroups are the groups that refuse the service's own
// accounts (AGENT-LINUX-RUNTIME §11.3, "The service's own accounts are
// held to more"): the member's refusing groups (adminGroups) and sudo's
// usual groups, since an account with no password has no prompt to be its
// boundary.
var serviceAdminGroups = append(slices.Clone(adminGroups), "sudo", "wheel", "admin")

// inAdminGroup reports whether u, a service account, is in one of
// serviceAdminGroups by name or by gid (its primary group and the groups
// that list it), or in gid 0.
func (db *accountDB) inAdminGroup(u pwEntry) bool {
	ids := db.gids(u)
	if slices.Contains(ids, 0) {
		return true
	}
	for _, g := range db.groups {
		if slices.Contains(serviceAdminGroups, g.name) && slices.Contains(ids, g.gid) {
			return true
		}
	}
	return false
}

// heldGroups are the groups this process holds: its gids and its
// supplementary groups. Tests replace it.
var heldGroups = func() ([]uint32, error) {
	sup, err := os.Getgroups()
	if err != nil {
		return nil, err
	}
	held := []uint32{uint32(os.Getgid()), uint32(os.Getegid())}
	for _, g := range sup {
		held = append(held, uint32(g))
	}
	return held, nil
}

// CheckAccounts runs the accounts check for pairing n, whose service
// runs as uid own, against the local databases, and checks the groups
// the service process itself holds.
func CheckAccounts(n string, cfg ServiceConfig, own uint32) error {
	db, err := readAccountDB()
	if err != nil {
		return fmt.Errorf("the local account databases can't be read: %w", err)
	}
	if err := checkAccounts(db, n, cfg, own); err != nil {
		return err
	}
	held, err := heldGroups()
	if err != nil {
		return fmt.Errorf("the service's groups can't be read: %w", err)
	}
	return checkHeldGroups(db, n, held)
}

// CheckAccountsFiles is the accounts check for pairing n against the local
// databases alone, without the groups of the calling process: install makes
// it after it has made the accounts, as root, whose own groups are not the
// service's (AGENT-LINUX-RUNTIME §2, "The accounts kept apart").
func CheckAccountsFiles(n string, cfg ServiceConfig, own uint32) error {
	db, err := readAccountDB()
	if err != nil {
		return fmt.Errorf("the local account databases can't be read: %w", err)
	}
	return checkAccounts(db, n, cfg, own)
}

// checkHeldGroups is an allow-list: the service process may hold only
// the gid of the connector's own group (vettid-c-<h>), as its real gid,
// its effective gid and its supplementary groups. Any other gid refuses,
// named in the group database or not, whatever the database says of the
// connector's account: the groups it holds are what systemd gave it, and
// may differ from the database's.
func checkHeldGroups(db *accountDB, n string, held []uint32) error {
	connGroup, ok := db.groupNamed(ConnectorUser(n))
	if !ok || connGroup.gid == 0 {
		return &AccountsError{Reason: ReasonServiceGroups}
	}
	for _, g := range held {
		if g != connGroup.gid {
			return &AccountsError{Reason: ReasonServiceGroups}
		}
	}
	return nil
}

// countNamed is how many entries of the user database, and of the group
// database, have name.
func (db *accountDB) countNamed(name string) (users, groups int) {
	for _, u := range db.users {
		if u.name == name {
			users++
		}
	}
	for _, g := range db.groups {
		if g.name == name {
			groups++
		}
	}
	return users, groups
}

// countUID is how many entries of the user database have uid.
func (db *accountDB) countUID(uid uint32) int {
	c := 0
	for _, u := range db.users {
		if u.uid == uid {
			c++
		}
	}
	return c
}

// checkAccounts is CheckAccounts on db. It returns an *AccountsError, or
// nil when every check passes.
func checkAccounts(db *accountDB, n string, cfg ServiceConfig, own uint32) error {
	fail := func(r Reason) error { return &AccountsError{Reason: r} }
	if cfg.MemberUID == 0 {
		return fail(ReasonMemberIsRoot)
	}
	if len(cfg.RunnerUIDs) != 2 {
		return fail(ReasonAccountMissing)
	}
	// The pairing's own names are in each database at most once (a second
	// entry of a name is read as the first by some readers and as the
	// last by others): the connector's, the runners' and the member
	// group's, which are also the groups of the connector and the runners.
	for _, name := range []string{ConnectorUser(n), RunnerUser(n, 1), RunnerUser(n, 2), MemberGroup(n)} {
		if u, g := db.countNamed(name); u > 1 || g > 1 {
			return fail(ReasonAccountAliased)
		}
	}
	// The accounts the names give must be the configuration's uids, and
	// the service must be the connector's.
	conn, ok := db.userNamed(ConnectorUser(n))
	if !ok || conn.uid != cfg.ConnectorUID || conn.uid != own {
		return fail(ReasonAccountMissing)
	}
	var runners [2]pwEntry
	for i := range runners {
		r, ok := db.userNamed(RunnerUser(n, i+1))
		if !ok || r.uid != cfg.RunnerUIDs[i] {
			return fail(ReasonAccountMissing)
		}
		runners[i] = r
	}
	member, ok := db.userWithUID(cfg.MemberUID)
	if !ok {
		return fail(ReasonAccountMissing)
	}
	memberGroup, ok := db.groupNamed(MemberGroup(n))
	if !ok {
		return fail(ReasonAccountMissing)
	}
	connGroup, ok := db.groupNamed(ConnectorUser(n))
	if !ok {
		return fail(ReasonAccountMissing)
	}
	// The uids.
	if conn.uid == 0 || conn.uid == member.uid {
		return fail(ReasonConnectorIsMember)
	}
	for _, r := range runners {
		if r.uid == 0 || r.uid == member.uid {
			return fail(ReasonRunnerIsMember)
		}
	}
	if runners[0].uid == runners[1].uid || runners[0].uid == conn.uid || runners[1].uid == conn.uid {
		return fail(ReasonRunnersNotApart)
	}
	// A uid with a second name: group lists name accounts, not uids, so a
	// second name of the member's uid could sit in the connector's group
	// and go unseen. Refused for each uid the check judges.
	for _, uid := range []uint32{member.uid, conn.uid, runners[0].uid, runners[1].uid} {
		if db.countUID(uid) != 1 {
			return fail(ReasonAccountAliased)
		}
	}
	// An administrator's group.
	if db.inAdminGroup(conn) {
		return fail(ReasonConnectorAdmin)
	}
	for _, r := range runners {
		if db.inAdminGroup(r) {
			return fail(ReasonRunnerAdmin)
		}
	}
	// The connector's primary group is its own.
	if conn.gid != connGroup.gid {
		return fail(ReasonAccountMissing)
	}
	// The accounts kept apart (§2).
	for _, r := range runners {
		if db.inGroup(r, connGroup.gid) || db.inGroup(r, memberGroup.gid) {
			return fail(ReasonRunnerGrouped)
		}
	}
	if db.inGroup(conn, memberGroup.gid) {
		return fail(ReasonConnectorInMember)
	}
	if db.inGroup(member, connGroup.gid) {
		return fail(ReasonMemberInConnector)
	}
	for _, r := range runners {
		// Every entry with the runner's gid (a second name for it counts)
		// lists no member, and at least one exists.
		named := false
		for _, g := range db.groups {
			if g.gid == r.gid {
				named = true
				if len(g.members) != 0 {
					return fail(ReasonRunnerGroupShared)
				}
			}
		}
		if !named {
			return fail(ReasonRunnerGroupShared)
		}
		for _, u := range db.users {
			if u.name != r.name && u.gid == r.gid {
				return fail(ReasonRunnerGroupShared)
			}
		}
		// The primary group is the group of the runner's own name (§2:
		// "each with its own primary group"): the gid the account carries
		// must be that group's.
		if rg, ok := db.groupNamed(r.name); !ok || rg.gid != r.gid {
			return fail(ReasonAccountMissing)
		}
	}
	// The member group holds only the member (§2): no other listed
	// member, and no other user has it as a primary group.
	for _, g := range db.groups {
		if g.gid != memberGroup.gid {
			continue
		}
		for _, m := range g.members {
			if m != member.name {
				return fail(ReasonMemberGroup)
			}
		}
	}
	for _, u := range db.users {
		if u.name != member.name && u.gid == memberGroup.gid {
			return fail(ReasonMemberGroup)
		}
	}
	// The connector's own group is read through by service.json (0640,
	// which holds run_env values), so it is held to the runner groups'
	// rule: no listed member, and no other user's primary group (chosen;
	// not in the spec).
	for _, g := range db.groups {
		if g.gid == connGroup.gid && len(g.members) != 0 {
			return fail(ReasonConnectorGroup)
		}
	}
	for _, u := range db.users {
		if u.name != conn.name && u.gid == connGroup.gid {
			return fail(ReasonConnectorGroup)
		}
	}
	return nil
}
