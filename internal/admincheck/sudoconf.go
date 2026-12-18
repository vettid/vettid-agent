package admincheck

import (
	"path"
	"regexp"
	"strings"
)

var sudoModuleDirRE = regexp.MustCompile(`^/usr/(local/)?lib(exec|64|32)?(/[a-z0-9_-]+-linux-[a-z0-9_]+)?/sudo$`)

// sudoersModule says whether m is sudo's own sudoers module: sudoers.so by
// name (found in sudo's module folder) or by a path in one of the system's.
func sudoersModule(m string) bool {
	if m == "sudoers.so" {
		return true
	}
	return path.Base(m) == "sudoers.so" && sudoModuleDirRE.MatchString(path.Dir(m))
}

// JudgeSudoConf judges /etc/sudo.conf (AGENT-LINUX-RUNTIME §11.1: "a policy
// plugin in /etc/sudo.conf other than sudoers_policy"). Directives are
// "Plugin", "Path", "Set" and "Debug"; any other directive, a Path or Set
// the code does not know, a plugin it does not know, or arguments on
// sudoers_policy (which can move the sudoers file or add a source) are
// "could not check" (chosen; not in the spec, which names only the plugin).
func JudgeSudoConf(text string, c *Collector) {
	for _, raw := range strings.Split(text, "\n") {
		l := strings.TrimSpace(raw)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		switch f[0] {
		case "Debug":
		case "Plugin":
			if len(f) < 3 {
				c.NotChecked(NUnparsed, "sudo_conf")
				continue
			}
			switch f[1] {
			case "sudoers_policy":
				switch {
				case !sudoersModule(f[2]):
					// The name is sudoers_policy but the module is not the
					// sudoers one: another policy, whatever it is called.
					c.Admin(RSudoPlugin, "")
				case len(f) > 3:
					c.NotChecked(NUnknownEntry, "sudoers_policy_args")
				}
			case "sudoers_io", "sudoers_audit", "sudoers_approval":
			default:
				if strings.Contains(f[1], "policy") {
					c.Admin(RSudoPlugin, "")
				} else {
					c.NotChecked(NUnknownEntry, f[1])
				}
			}
		case "Path":
			if len(f) < 2 {
				c.NotChecked(NUnparsed, "sudo_conf")
				continue
			}
			switch f[1] {
			case "askpass", "noexec", "intercept", "devsearch", "sesh":
			default:
				c.NotChecked(NUnknownEntry, "path_"+f[1])
			}
		case "Set":
			if len(f) < 2 {
				c.NotChecked(NUnparsed, "sudo_conf")
				continue
			}
			switch f[1] {
			case "disable_coredump", "group_source", "max_groups", "probe_interfaces":
			default:
				c.NotChecked(NUnknownEntry, "set_"+f[1])
			}
		default:
			c.NotChecked(NUnparsed, "sudo_conf")
		}
	}
}
