package admincheck

import (
	"errors"
	"io/fs"
	"strings"
)

// ReadConditions reads the facts the allowlist's conditional entries need
// (§11.4), fresh each time: nothing is kept between checks. read gives a
// file's content (the production caller passes os.ReadFile). A file that
// doesn't exist counts as absent; any other error is returned, and the
// caller makes the check not checked (every check fails closed, §11.1).
//
// fwupd 2 reads fwupd.conf, then its mutable copy under /var/etc (where
// fwupdmgr modify-config writes when /etc is read-only), earlier ones
// daemon.conf; OnlyTrusted is on unless set off (any value but a
// case-insensitive "true" is off here). The nsswitch.conf line for sudo
// rules is matched case-insensitively, as sudo does, and any source other
// than "files" (or a bracketed action) means rules from the network.
func ReadConditions(read func(string) ([]byte, error)) (Conditions, error) {
	c := Conditions{FwupdOnlyTrusted: true, LocalSudoRules: true}
	for _, f := range []string{"/etc/fwupd/fwupd.conf", "/var/etc/fwupd/fwupd.conf", "/etc/fwupd/daemon.conf"} {
		b, err := read(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Conditions{}, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "OnlyTrusted" && !strings.EqualFold(strings.TrimSpace(v), "true") {
				c.FwupdOnlyTrusted = false
			}
		}
	}
	b, err := read("/etc/nsswitch.conf")
	if err != nil {
		return Conditions{}, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "sudoers") {
			for _, src := range strings.Fields(strings.SplitN(v, "#", 2)[0]) {
				if !strings.EqualFold(src, "files") && !strings.HasPrefix(src, "[") {
					c.LocalSudoRules = false
				}
			}
		}
	}
	return c, nil
}
