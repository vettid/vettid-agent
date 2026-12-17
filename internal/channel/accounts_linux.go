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
)

// Reason is why the accounts check failed: a fixed word, safe to log.
type Reason string

// The reasons, one per check (the texts are the service's).
const (
	ReasonAccountMissing    Reason = "account_missing"     // an account or the member's group is not in the local databases, or has another uid than the configuration's
	ReasonMemberIsRoot      Reason = "member_is_root"      // the member's uid is 0
	ReasonConnectorIsMember Reason = "connector_is_member" // the connector's account is the member's or root's
	ReasonRunnerIsMember    Reason = "runner_is_member"    // a runner's account is the member's or root's
	ReasonRunnersNotApart   Reason = "runners_not_apart"   // the runners' uids are not two distinct uids other than the connector's
	ReasonConnectorAdmin    Reason = "connector_admin"     // the connector's account is in an administrator's group
	ReasonRunnerAdmin       Reason = "runner_admin"        // a runner's account is in an administrator's group
	ReasonRunnerGrouped     Reason = "runner_grouped"      // a runner is in the connector's group or the member's
	ReasonConnectorInMember Reason = "connector_in_member" // the connector's account is in the member's group
	ReasonMemberInConnector Reason = "member_in_connector" // the member is in the connector's group
	ReasonRunnerGroupShared Reason = "runner_group_shared" // a runner's own group has a member, or is another user's primary group
	ReasonAccountAliased    Reason = "account_aliased"     // the member's, the connector's or a runner's uid has more than one entry in the user database
	ReasonServiceGroups     Reason = "service_groups"      // the service itself holds gid 0, an administrator's group or the member's group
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

// parseAccountDB reads passwd and group lines. A line that does not
// parse is an error: a database that can't be read as a whole is not
// judged (the check fails closed).
func parseAccountDB(passwd, group io.Reader) (*accountDB, error) {
	db := &accountDB{}
	sc := bufio.NewScanner(passwd)
	sc.Buffer(nil, maxDBLine)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") {
			continue
		}
		f := strings.Split(l, ":")
		if len(f) < 4 {
			return nil, errors.New("a line of the user database does not parse")
		}
		uid, ok1 := parseUint32(f[2])
		gid, ok2 := parseUint32(f[3])
		if !ok1 || !ok2 {
			return nil, errors.New("a line of the user database does not parse")
		}
		db.users = append(db.users, pwEntry{name: f[0], uid: uid, gid: gid})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sc = bufio.NewScanner(group)
	sc.Buffer(nil, maxDBLine)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "+") || strings.HasPrefix(l, "-") {
			continue
		}
		f := strings.Split(l, ":")
		if len(f) < 4 {
			return nil, errors.New("a line of the group database does not parse")
		}
		gid, ok := parseUint32(f[2])
		if !ok {
			return nil, errors.New("a line of the group database does not parse")
		}
		var members []string
		if f[3] != "" {
			members = strings.Split(f[3], ",")
		}
		db.groups = append(db.groups, grEntry{name: f[0], gid: gid, members: members})
	}
	return db, sc.Err()
}

func readAccountDB() (*accountDB, error) {
	p, err := os.Open(passwdPath)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	g, err := os.Open(groupPath)
	if err != nil {
		return nil, err
	}
	defer g.Close()
	return parseAccountDB(p, g)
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

// inAdminGroup reports whether u is in one of the refusing groups
// (adminGroups) by name or by gid, or in gid 0 (as the channel judges
// the member, AGENT-LINUX-RUNTIME §11.1).
func (db *accountDB) inAdminGroup(u pwEntry) bool {
	ids := db.gids(u)
	if slices.Contains(ids, 0) {
		return true
	}
	for _, g := range db.groups {
		if slices.Contains(adminGroups, g.name) && slices.Contains(ids, g.gid) {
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

// checkHeldGroups refuses a service process that holds gid 0, the gid of
// a refusing group (adminGroups) or the member group's gid, whatever the
// group database says of the connector's account: the groups it holds
// are what systemd gave it, and may differ from the database's.
func checkHeldGroups(db *accountDB, n string, held []uint32) error {
	if slices.Contains(held, 0) {
		return &AccountsError{Reason: ReasonServiceGroups}
	}
	for _, g := range db.groups {
		if (slices.Contains(adminGroups, g.name) || g.name == MemberGroup(n)) && slices.Contains(held, g.gid) {
			return &AccountsError{Reason: ReasonServiceGroups}
		}
	}
	return nil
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
	}
	return nil
}
