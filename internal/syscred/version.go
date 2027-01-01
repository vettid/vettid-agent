package syscred

import (
	"regexp"
	"strconv"
	"strings"
)

// systemdVersionRE is the first line of `systemctl --version`:
// "systemd 255 (255.4-1ubuntu8)". The number may carry dotted parts and a
// distribution's suffix that starts with a digit ("257.3-1-arch"); anything
// else after the number, such as "252~rc1" or "252-rc1", is not a release
// and is not read. After a space the rest of the line is free.
var systemdVersionRE = regexp.MustCompile(`^systemd ([0-9]{1,6})(\.[0-9]+)*(-[0-9][0-9A-Za-z.+_-]*)?( .*)?$`)

// ParseSystemdVersion reads the systemd version's number from the output of
// `systemctl --version`: its first line, strictly (chosen; not in the spec).
func ParseSystemdVersion(out string) (int, bool) {
	line, _, _ := strings.Cut(out, "\n")
	m := systemdVersionRE.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}
