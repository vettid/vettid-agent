package admincheck

import (
	"bufio"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// The local account files as the checks read them (AGENT-LINUX-RUNTIME
// §11.5): /etc/passwd, /etc/group and /etc/shadow. A line that does not
// parse fails the whole file (it is "could not check"), as the accounts
// check of the channel does.

// User is a line of /etc/passwd.
type User struct {
	Name     string
	Password string // the second field: "x" when /etc/shadow holds it
	UID, GID uint32
}

// Group is a line of /etc/group.
type Group struct {
	Name    string
	GID     uint32
	Members []string
}

// Accounts is the parsed passwd and group files.
type Accounts struct {
	Users  []User
	Groups []Group
}

var errAccounts = errors.New("a line of the account files does not parse")

const maxLine = 1 << 20

func scanLines(s string, f func(string) error) error {
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(nil, maxLine)
	for sc.Scan() {
		l := sc.Text()
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if err := f(l); err != nil {
			return err
		}
	}
	return sc.Err()
}

func u32(s string) (uint32, bool) {
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}

// ParseAccounts reads the passwd and group files. Lines of NIS compat
// ("+", "-") and NUL bytes refuse the file (the builds read no NIS).
func ParseAccounts(passwd, group string) (*Accounts, error) {
	a := &Accounts{}
	err := scanLines(passwd, func(l string) error {
		if l[0] == '+' || l[0] == '-' || strings.IndexByte(l, 0) >= 0 {
			return errAccounts
		}
		f := strings.Split(l, ":")
		if len(f) != 7 || f[0] == "" || strings.TrimSpace(f[0]) != f[0] {
			return errAccounts
		}
		uid, ok1 := u32(f[2])
		gid, ok2 := u32(f[3])
		if !ok1 || !ok2 {
			return errAccounts
		}
		a.Users = append(a.Users, User{Name: f[0], Password: f[1], UID: uid, GID: gid})
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = scanLines(group, func(l string) error {
		if l[0] == '+' || l[0] == '-' || strings.IndexByte(l, 0) >= 0 {
			return errAccounts
		}
		f := strings.Split(l, ":")
		if len(f) != 4 || f[0] == "" || strings.TrimSpace(f[0]) != f[0] {
			return errAccounts
		}
		gid, ok := u32(f[2])
		if !ok {
			return errAccounts
		}
		var m []string
		if f[3] != "" {
			m = strings.Split(f[3], ",")
			for _, x := range m {
				if x == "" || strings.TrimSpace(x) != x {
					return errAccounts
				}
			}
		}
		a.Groups = append(a.Groups, Group{Name: f[0], GID: gid, Members: m})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return a, nil
}

// UserByUID is the account with this uid, and whether there is exactly one.
func (a *Accounts) UserByUID(uid uint32) (User, bool) {
	var u User
	n := 0
	for _, x := range a.Users {
		if x.UID == uid {
			u, n = x, n+1
		}
	}
	return u, n == 1
}

// GIDs are the groups of a user: its primary group and every group that
// lists it.
func (a *Accounts) GIDs(u User) []uint32 {
	ids := []uint32{u.GID}
	for _, g := range a.Groups {
		if slices.Contains(g.Members, u.Name) && !slices.Contains(ids, g.GID) {
			ids = append(ids, g.GID)
		}
	}
	return ids
}

// GroupNames are the names of every group entry with a gid in ids.
func (a *Accounts) GroupNames(ids []uint32) []string {
	var names []string
	for _, g := range a.Groups {
		if slices.Contains(ids, g.GID) {
			names = append(names, g.Name)
		}
	}
	return names
}

// Subject is an account the checks judge: the member, or one of the
// service's own.
type Subject struct {
	User   User
	GIDs   []uint32
	Groups []string // names of the groups of GIDs
}

// SubjectByUID builds the subject of uid; it fails if the account is not
// in the user database exactly once.
func (a *Accounts) SubjectByUID(uid uint32) (Subject, bool) {
	u, ok := a.UserByUID(uid)
	if !ok {
		return Subject{}, false
	}
	ids := a.GIDs(u)
	return Subject{User: u, GIDs: ids, Groups: a.GroupNames(ids)}, true
}

// InGID says whether the subject is in the group gid.
func (s Subject) InGID(gid uint32) bool { return slices.Contains(s.GIDs, gid) }

// RefusingGroup is the name of a refusing group the subject holds, "" for
// none: by name, by the gid of a group of such a name (a second name for
// the same gid is caught, since the subject's groups are gids), and gid 0 whatever its name (§11.1).
func (a *Accounts) RefusingGroup(s Subject, refusing []string) string {
	if s.InGID(0) {
		return "root"
	}
	for _, g := range a.Groups {
		if s.InGID(g.GID) && slices.Contains(refusing, g.Name) {
			return g.Name
		}
	}
	return ""
}

// ParseShadow reads /etc/shadow: each account's password field. A line
// that is not "name:field:..." with at least two fields fails the file.
func ParseShadow(s string) (map[string][]string, error) {
	m := map[string][]string{}
	err := scanLines(s, func(l string) error {
		if strings.IndexByte(l, 0) >= 0 {
			return errAccounts
		}
		f := strings.Split(l, ":")
		if len(f) < 2 || f[0] == "" {
			return errAccounts
		}
		m[f[0]] = append(m[f[0]], f[1])
		return nil
	})
	return m, err
}

// EmptyPasswords lists the accounts whose password is empty (not "!", "*",
// "!!" or a "!" before a hash, which lock it), judged as pam_unix does: the
// hash is the passwd field, except that when the field is "x" or "##name"
// it is the shadow line's. An empty field counts wherever it is read: an
// empty passwd field counts whatever the shadow file says, and a shadow
// field that appears twice counts if either is empty (§11.1). shadow may be
// nil when the file is absent.
func EmptyPasswords(a *Accounts, shadow map[string][]string) map[string]bool {
	empty := map[string]bool{}
	for _, u := range a.Users {
		if u.Password == "x" || u.Password == "##"+u.Name {
			if slices.Contains(shadow[u.Name], "") {
				empty[u.Name] = true
			}
			continue
		}
		if u.Password == "" {
			empty[u.Name] = true
		}
	}
	return empty
}
