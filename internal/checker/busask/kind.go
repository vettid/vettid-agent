package busask

// One polkit question for each kind of subject (AGENT-LINUX-RUNTIME §11.4,
// points 1, 2 and 5). polkitd's implicit answer for a subject depends on the
// triple (uid, local, active) and the action alone, so where no rules file
// can reach the process the checker asks every action once for each kind of
// subject and gives the others of the kind the answers. The key is read
// from logind as polkitd reads it, never from the checker's built
// admincheck.Kind: that one folds every session with no seat into one kind
// and reads the user's State only when there is a seat.

import (
	"errors"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// kindKey is the kind of subject polkitd answers by (point 1).
type kindKey struct {
	uid uint32
	// local: the subject's session has a seat (Session.Seat isn't empty).
	local bool
	// active: the user's logind State is "active", whatever the seats.
	active bool
}

// subjKey is what one reading of /proc and logind says of a subject.
type subjKey struct {
	key kindKey
	// sess is the session the subject is in ("" for none): compared on the
	// second reading, not part of the key.
	sess string
	// certain is false for a subject whose key can't be told (point 5): it
	// is asked itself, judged as Either, and belongs to no kind.
	certain bool
}

// readKeys reads the key of each subject: the session from its cgroup, a
// session scope being that session and the member's user slice (the manager
// subject) the user's Display session, anything else none; then the
// session's Seat and the user's State. A subject whose cgroup can't be read,
// whose session or Display isn't among the member's sessions listed at the
// attempt's start (before), whose Display is missing or whose user slice is
// another user's is not certain; its session id is kept all the same, so a
// move from one session that isn't listed to another is seen on the second
// reading. A logind property that can't be read is the pass's code "logind":
// not asked around, as today. A session that is gone by the time its Seat is
// read is the sessions changing: gone is true, and the attempt is repeated.
func (a *BusAsker) readKeys(b Bus, uid uint32, before []session, subs []*subj) (keys []subjKey, code string, gone bool) {
	listed := map[string]session{}
	for _, s := range before {
		listed[s.ID] = s
	}
	local := map[string]bool{}
	var active, haveActive, haveDisplay bool
	var display string
	out := make([]subjKey, len(subs))
	for i, s := range subs {
		pl, err := a.Host.SubjectPlace(s.proc)
		if err != nil {
			continue // not certain
		}
		sess := pl.Session
		if sess == "" && pl.UserSlice {
			if pl.UID != uid {
				continue
			}
			if !haveDisplay {
				d, code := a.displayOf(b, uid)
				if code != "" {
					return nil, code, false
				}
				display, haveDisplay = d, true
			}
			if display == "" {
				continue
			}
			sess = display
		}
		k := subjKey{key: kindKey{uid: uid}, sess: sess, certain: true}
		if sess != "" {
			ls, ok := listed[sess]
			if !ok {
				out[i] = subjKey{sess: sess} // not certain
				continue
			}
			l, ok := local[sess]
			if !ok {
				seat, err := b.SessionSeat(a.ctx(), Session{ID: ls.ID, Path: ls.Path})
				if errors.Is(err, ErrNoSuchSession) && a.ctx().Err() == nil {
					return nil, "", true
				}
				if err != nil || !okString(seat) {
					return nil, a.logindCode(err), false
				}
				l = seat != ""
				local[sess] = l
			}
			if !haveActive {
				active, err = b.UserActive(a.ctx(), uid)
				if errors.Is(err, ErrNoSuchUser) && a.ctx().Err() == nil {
					return nil, "", true // the user's sessions all ended: as the sessions changing
				}
				if err != nil {
					return nil, a.logindCode(err), false
				}
				haveActive = true
			}
			k.key.local, k.key.active = l, active
		}
		out[i] = k
	}
	return out, "", false
}

// displayOf reads the user's Display session; a property that can't be read
// gives the pass's code.
func (a *BusAsker) displayOf(b Bus, uid uint32) (string, string) {
	d, err := b.UserDisplay(a.ctx(), uid)
	if err != nil || !okString(d) {
		return "", a.logindCode(err)
	}
	return d, ""
}

// planKinds gives each subject its key and its representative: the first
// certain subject of its kind in the order asked (point 2). A subject that
// isn't certain is asked itself and judged as Either (point 5).
func planKinds(subs []*subj, keys []subjKey) {
	first := map[kindKey]*subj{}
	for i, s := range subs {
		s.key, s.rep = keys[i], nil
		if !s.key.certain {
			s.kind = admincheck.Either
			continue
		}
		if r, ok := first[s.key.key]; ok {
			s.rep = r
		} else {
			first[s.key.key] = s
		}
	}
}
