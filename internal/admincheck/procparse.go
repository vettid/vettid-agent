package admincheck

import (
	"strconv"
	"strings"
)

// Readers of /proc/<pid>/stat and /proc/<pid>/status, shared by the
// measurement probe and the checker oneshot (AGENT-LINUX-CHECKER §5.2 and
// §6). They are pure: the caller reads the file.

// StatStartTime is field 22 of /proc/<pid>/stat, the process's start time
// in clock ticks since boot (Linux 5.5 and later); 0 when the line can't be
// read. The comm field may hold ") ", so the fields are counted from the
// last ")".
func StatStartTime(stat []byte) uint64 {
	f := statFields(stat)
	if len(f) < 20 {
		return 0
	}
	v, _ := strconv.ParseUint(f[19], 10, 64)
	return v
}

// StatState is the process state letter (field 3), or 0.
func StatState(stat []byte) byte {
	f := statFields(stat)
	if len(f) < 1 || len(f[0]) != 1 {
		return 0
	}
	return f[0][0]
}

// statFields are the fields after the comm, so field 3 is index 0.
func statFields(stat []byte) []string {
	i := strings.LastIndexByte(string(stat), ')')
	if i < 0 || i+2 > len(stat) {
		return nil
	}
	return strings.Fields(string(stat[i+2:]))
}

// StatusUids says whether all four uids of a /proc/<pid>/status are uid.
func StatusUids(st, uid string) bool {
	for _, line := range strings.Split(st, "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			ids := strings.Fields(rest)
			return len(ids) == 4 && ids[0] == uid && ids[1] == uid && ids[2] == uid && ids[3] == uid
		}
	}
	return false
}

// StatusNoNewPrivs says whether the status shows NoNewPrivs 1 (true), 0
// (false), and whether the line was found at all.
func StatusNoNewPrivs(st string) (set, found bool) {
	for _, line := range strings.Split(st, "\n") {
		if rest, ok := strings.CutPrefix(line, "NoNewPrivs:"); ok {
			switch strings.TrimSpace(rest) {
			case "1":
				return true, true
			case "0":
				return false, true
			}
			return false, false
		}
	}
	return false, false
}

// SessionKind is the kind polkitd judges a logind session by (§11.4): its
// logind backend calls a session local when it has a seat
// (sd_session_get_seat) and active when the session's user is active
// (sd_uid_get_state: any of the user's sessions is active); a session that
// isn't local is judged by allow_any, whatever its state. Remote isn't
// consulted.
func SessionKind(hasSeat, userActive bool) Kind {
	switch {
	case !hasSeat:
		return NoSession
	case userActive:
		return Active
	}
	return Inactive
}
