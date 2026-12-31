package install

// The checker oneshot's units and the two tmpfiles.d files, and their
// writing and removal on Linux (AGENT-LINUX-CHECKER §2, §3.5, §3.6, §7).
// The text is generated here and is plain text, so it is built on every
// platform; the writing (checkerfiles.go) takes its folders and its
// commands from a Host. Their unit tests use a Unix file system's paths and
// modes, so they run on Linux and macOS, not on Windows; the root tests run
// on Linux only.

import (
	"fmt"
	"path"
	"strings"

	"github.com/vettid/vettid-agent/internal/checker"
)

// TmpfilesDir is where the tmpfiles.d files are written.
const TmpfilesDir = "/etc/tmpfiles.d"

// PolicyCheckDir is the shared policy-check requests' folder (§2).
const PolicyCheckDir = "/run/vettid-policycheck"

// PolicyCheckStateDir is the folder of the pass's record and the pending
// markers (§2; root's, 0700, made by a `d` line of vettid-policycheck.conf).
const PolicyCheckStateDir = "/var/lib/vettid-policycheck"

// The shared files of §2: the first install adds them, the last uninstall
// removes them. The policy-check units come with them (PolicyCheckServiceText,
// PolicyCheckWatchText and PolicyCheckReqPathText below).
const (
	// CheckerSharedTmpfiles is the file with the parent /run/vettid-checker.
	CheckerSharedTmpfiles = "vettid-checker.conf"
	// PolicyCheckTmpfiles is the file with /run/vettid-policycheck and its
	// folders.
	PolicyCheckTmpfiles = "vettid-policycheck.conf"
)

// The shared policy-check units' names (AGENT-LINUX-RUNTIME §2, AGENT-LINUX-CHECKER
// §2, §3.6).
const (
	PolicyCheckServiceUnit = "vettid-policycheck.service"
	// PolicyCheckPathUnit is the one path unit of builds up to 0.1.20, with a
	// PathChanged= for each watched path; an install or upgrade removes it
	// once the instances of PolicyCheckWatchTemplate are enabled.
	PolicyCheckPathUnit    = "vettid-policycheck.path"
	PolicyCheckReqPathUnit = "vettid-policycheck-req.path"
	// PolicyCheckTimerUnit starts the service two minutes after boot and then
	// every 24 hours of running time (CHECKER §3.6).
	PolicyCheckTimerUnit = "vettid-policycheck.timer"
)

// CheckerServiceUnit is the unit's name for pairing n's checker oneshot.
func CheckerServiceUnit(n string) string { return "vettid-checker-" + n + ".service" }

// CheckerPathUnit is the unit's name for pairing n's request watch.
func CheckerPathUnit(n string) string { return "vettid-checker-" + n + ".path" }

// CheckerTmpfiles is the name of pairing n's tmpfiles.d file.
func CheckerTmpfiles(n string) string { return "vettid-checker-" + n + ".conf" }

// CheckerServiceText is the checker oneshot's unit (§2, §3.5, §7): root,
// the system bus and the host's whole /proc left reachable (no
// InaccessiblePaths= on /run/dbus; no PrivatePIDs=, ProtectProc=,
// ProcSubset= or PrivateUsers=), written to its own folder only. It has no
// [Install]: the path unit starts it. StartLimitIntervalSec=0, since it
// always exits 0 and a limit hit would refuse every run (§3.5).
func CheckerServiceText(n string) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=VettID agent administrator check (%s)", n)
	w("StartLimitIntervalSec=0")
	w("")
	w("[Service]")
	w("Type=oneshot")
	w("ExecStart=%s checker --name %s", ProgramPath, n)
	for _, l := range []string{
		"ProtectSystem=strict",
		"ReadWritePaths=" + checker.Dir(n),
		"ProtectHome=read-only",
		"PrivateTmp=yes",
		"PrivateNetwork=yes",
		"RestrictAddressFamilies=AF_UNIX",
		"NoNewPrivileges=yes",
		// To start the no-session subject as the member, to stop it, and to
		// read polkit's folders where a distribution makes them polkitd's.
		"CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL CAP_DAC_READ_SEARCH",
	} {
		w("%s", l)
	}
	return b.String()
}

// pathText is a path unit that starts its same-named oneshot when a folder
// is not empty. No MakeDirectory= (§2); the trigger limit is written out,
// not left to the default (§3.5).
func pathText(description, dir, unit string) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=%s", description)
	w("After=systemd-tmpfiles-setup.service")
	w("")
	w("[Path]")
	w("DirectoryNotEmpty=%s", dir)
	if unit != "" {
		w("Unit=%s", unit)
	}
	w("TriggerLimitIntervalSec=2s")
	w("TriggerLimitBurst=200")
	w("")
	w("[Install]")
	w("WantedBy=paths.target")
	return b.String()
}

// CheckerPathText is pairing n's request watch (§2, §3.5).
func CheckerPathText(n string) string {
	return pathText("VettID agent administrator check requests ("+n+")", checker.Dir(n)+"/req", "")
}

// PolicyCheckReqPathText is the helpers' request watch for the shared
// policy check (§2, §3.6): its own path unit, not an entry of
// vettid-policycheck.path, since a MakeDirectory= there would make
// polkit's folders (§2); and it has none itself.
func PolicyCheckReqPathText() string {
	return pathText("VettID agent policy check requests", PolicyCheckDir+"/req", PolicyCheckServiceUnit)
}

// polkitBases are the folders polkitd reads, in the order it prefers them
// (AGENT-LINUX-RUNTIME §2, "The policy check").
var polkitBases = []string{"/etc/polkit-1", "/run/polkit-1", "/usr/local/share/polkit-1", "/usr/share/polkit-1"}

// PolicyCheckWatchTemplate is the template of the policy check's watches
// (AGENT-LINUX-RUNTIME §2): one instance for each watched path, named by
// `systemd-escape --path`, each with `PathChanged=%f`.
//
// One path unit with a PathChanged= for each path (the unit of builds up to
// 0.1.20, PolicyCheckPathUnit) has a fault that was measured on Ubuntu 26.04
// (systemd 259) and AlmaLinux 10.3 (systemd 257): a PathChanged= on a path
// that does not exist hides changes to existing watched files in the same
// folder (or one below it), so that a rename over /etc/subgid, `sed -i` on
// /etc/nsswitch.conf and an rpm-style rename over a helper start no pass.
// One unit for each path, with the same lines, sees every one of these.
// Splitting off only the paths that may be missing does not work: which folder
// a missing path is watched from changes as paths come and go (chosen; not in
// the spec).
const PolicyCheckWatchTemplate = "vettid-policycheck-watch@.path"

// PolicyCheckWatchPrefix starts the name of each instance's unit.
const PolicyCheckWatchPrefix = "vettid-policycheck-watch@"

// PolicyCheckWatchText is the template's text: the instance's path is %f, the
// unit it starts is the policy-check service (a template's default would be an
// instance of the service). No MakeDirectory=: it would make every watched
// path that is missing, which would change what polkitd reads (AGENT-LINUX-
// CHECKER §2). The trigger limit is written out, as the other path units' is.
func PolicyCheckWatchText() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=VettID agent policy check trigger (%%f)")
	w("")
	w("[Path]")
	w("PathChanged=%%f")
	w("Unit=%s", PolicyCheckServiceUnit)
	w("TriggerLimitIntervalSec=2s")
	w("TriggerLimitBurst=200")
	w("")
	w("[Install]")
	w("WantedBy=paths.target")
	return b.String()
}

// PolicyCheckWatchPaths are the paths the policy check watches, one unit
// each (AGENT-LINUX-RUNTIME §2): the actions and rules.d folders and
// polkitd.conf under each of polkit's folders (12), each of the allowed
// helper programs (checker.HelperPrograms, a fixed list), /etc/alternatives
// (checker.AlternativesDir), /etc/subgid and /etc/nsswitch.conf (the subgid
// scan, §11.4), and the group sources (§11.4, "Group sources"): the five
// userdb folders, the services of systemd's userdb, nscd's and sssd's
// folders (checker.GroupSourceWatch). A path that is absent is watched by
// its unit from the nearest existing folder above it, and starts the pass
// when it appears.
//
// /etc/alternatives is watched always: a link in an actions folder may lead
// through one link there (Debian's firewalld does), and update-alternatives
// retargets it without touching a polkit folder. The package check counts
// such a link only when its unit is enabled (chosen; not in the spec).
func PolicyCheckWatchPaths() []string { return policyCheckWatchPaths(checker.HelperPrograms()) }

func policyCheckWatchPaths(helpers []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, base := range polkitBases {
		for _, e := range []string{"actions", "rules.d", "polkitd.conf"} {
			add(base + "/" + e)
		}
	}
	for _, p := range helpers {
		add(p)
	}
	add(checker.AlternativesDir)
	add("/etc/subgid")
	add("/etc/nsswitch.conf")
	for _, p := range checker.GroupSourceWatch {
		add(p)
	}
	return out
}

// PolicyCheckWatchUnit is the name of the instance that watches p, the escaped
// path as `systemd-escape --path` gives it. An error for a path a unit name
// can't be made of (not absolute or not clean, "/" itself, or a name over the
// 255 bytes of a unit's).
func PolicyCheckWatchUnit(p string) (string, error) {
	e, ok := escapePath(p)
	name := PolicyCheckWatchPrefix + e + ".path"
	if !ok || len(name) > 255 {
		return "", fmt.Errorf("the policy check's watch can't be named for the path %q", p)
	}
	return name, nil
}

// PolicyCheckWatchUnits are the instances' names, for the paths of
// PolicyCheckWatchPaths. An error if a path can't be named; no instance is
// ever left out silently.
func PolicyCheckWatchUnits() ([]string, error) { return watchUnits(PolicyCheckWatchPaths()) }

func watchUnits(paths []string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		u, err := PolicyCheckWatchUnit(p)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// escapePath is `systemd-escape --path` of p (systemd's unit_name_path_escape):
// the leading and the trailing "/" are dropped, each "/" is "-", and every
// byte that is not one of [A-Za-z0-9:_.] is \xNN, as is a "." that starts the
// name; the root is "-". false for a path that is not absolute or not clean,
// or holds a NUL.
func escapePath(p string) (string, bool) {
	if !path.IsAbs(p) || path.Clean(p) != p || strings.ContainsRune(p, 0) {
		return "", false
	}
	if p == "/" {
		return "-", true
	}
	rest := p[1:]
	var b strings.Builder
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c == '/':
			b.WriteByte('-')
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ':', c == '_':
			b.WriteByte(c)
		case c == '.' && i != 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "\\x%02x", c)
		}
	}
	return b.String(), true
}

// PolicyCheckServiceText is vettid-policycheck.service
// (AGENT-LINUX-RUNTIME §2, AGENT-LINUX-CHECKER §3.6): root, a oneshot, started
// by its two path units, by its timer at boot and by install. It exits 0
// whenever it ends by itself and has no start limit, since the request watch
// is a second trigger and a limit hit would refuse every start (§3.6). It has
// no [Install] section: a oneshot wanted by multi-user.target keeps the boot
// "starting" for as long as it runs, up to 12 minutes with a stale package
// lock, so vettid-policycheck.timer starts it instead.
//
// The sandbox is what the pass needs and no more (RUNTIME §2):
//   - TimeoutStartSec=720 is 600 + 60 + 60 seconds: the pass, the late
//     writes (one end for the whole pass, the reruns included: 660 seconds
//     at most), and a margin of 60 so that systemd's kill never comes before
//     the pass's own end;
//   - CAP_DAC_READ_SEARCH to read polkit's folders where a distribution makes
//     them polkitd's, and CAP_CHOWN because the write of admin.json sets the
//     file's group;
//   - RestrictAddressFamilies=none (0.1.15): no address family at all, since
//     a group source that would need a socket or the network is refused first
//     (§11.4, "Group sources"), so the pass needs no socket, and the sockets
//     left in /run/systemd (the userdb folder's) can't be connected to;
//   - the rpm database folders writable (a "-" says: if present) only because
//     rpm itself writes its -shm and -wal files and its lock files there; the
//     pass opens nothing there for writing, and first requires the main file
//     to exist (a root `rpm -q` in an empty writable folder makes a database);
//   - the pass's own folder, /var/lib/vettid-policycheck, for the record and
//     the markers.
//
// On systemd 255, ProtectKernelTunables=yes leaves /run writable under
// ProtectSystem=strict (measured), and this service judges polkit's inputs,
// among them /run/polkit-1/rules.d and /run/polkit-1/actions. So all of /run
// is read only to it, with ReadWritePaths= making its own folder writable
// (chosen; not in the spec). A path in ReadWritePaths= stays writable
// whatever the order of the two lines.
func PolicyCheckServiceText() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=VettID agent policy check")
	w("After=nss-user-lookup.target sssd.service systemd-tmpfiles-setup.service")
	w("StartLimitIntervalSec=0")
	w("")
	w("[Service]")
	w("Type=oneshot")
	w("ExecStart=%s policycheck", ProgramPath)
	for _, l := range []string{
		"TimeoutStartSec=720",
		"UMask=0077",
		"NoNewPrivileges=yes",
		"RestrictSUIDSGID=yes",
		"RestrictRealtime=yes",
		"LockPersonality=yes",
		"ProtectKernelTunables=yes",
		"ProtectKernelModules=yes",
		"ProtectKernelLogs=yes",
		"ProtectClock=yes",
		"ProtectHostname=yes",
		"SystemCallFilter=~@mount @module @reboot @swap @raw-io @clock",
		"SystemCallErrorNumber=EPERM",
		"PrivateDevices=yes",
		"KeyringMode=private",
		"LimitCORE=1",
		"PrivateTmp=yes",
		"PrivateIPC=yes",
		"PrivateNetwork=yes",
		"RestrictAddressFamilies=none",
		"SystemCallArchitectures=native",
		"RestrictNamespaces=yes",
		"ProtectControlGroups=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"ReadOnlyPaths=/run",
		"ReadWritePaths=/etc/vettid-agent " + PolicyCheckDir + " " + PolicyCheckStateDir + " -/var/lib/rpm -/usr/lib/sysimage/rpm",
		"InaccessiblePaths=-/run/dbus",
		// /run/systemd is an empty read-only tmpfs, with no "-": a unit that
		// can't build it does not run. InaccessiblePaths=-/run/systemd/private
		// made systemd fail with 226 under SELinux (an AVC on mounting over
		// the socket node), so the folder is replaced (chosen; not in the
		// spec). The unit logs to its standard error, which systemd opened
		// before the sandbox, so it needs no socket of the journal, which the
		// tmpfs leaves out; it has no address family (§2, 0.1.15), so nothing
		// in what is left of /run/systemd can be connected to.
		"TemporaryFileSystem=/run/systemd:ro",
		// It reads the group sources (§11.4, "Group sources"), so it sees the
		// real folder of systemd's userdb sockets. That brings
		// io.systemd.DynamicUser back for this unit, which is only the
		// program's own code as root (chosen; not in the spec). The "-" keeps
		// the unit running where the folder is not there; the rule then
		// refuses, since PID 1 always serves io.systemd.DynamicUser.
		"BindReadOnlyPaths=-/run/systemd/userdb",
		"CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_CHOWN",
	} {
		w("%s", l)
	}
	return b.String()
}

// PolicyCheckTimerText is vettid-policycheck.timer (CHECKER §3.6): it starts
// the service 2 minutes after boot, so that nothing waits for the pass, and
// again 24 hours after each start of the service, counted in running time
// (the timer's clock stops while the computer sleeps): a net under the
// watches, for a change they do not see (RUNTIME §11.4, "What the watches
// don't see"). It has no RandomizedDelaySec= (chosen; not in the spec): that
// delay applies to OnBootSec= as well (measured), so the pass at boot could
// come up to the delay late, and a pass on one computer has no load to
// spread. Install starts the timer, after its own pass, so that the
// repeat runs without a reboot.
func PolicyCheckTimerText() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=VettID agent policy check at boot and daily")
	w("")
	w("[Timer]")
	w("OnBootSec=2min")
	w("OnUnitActiveSec=24h")
	w("")
	w("[Install]")
	w("WantedBy=timers.target")
	return b.String()
}

// dLines are tmpfiles.d `d` lines for folders, root's and 0700.
func dLines(dirs ...string) string {
	var b strings.Builder
	for _, d := range dirs {
		fmt.Fprintf(&b, "d %s 0700 root root -\n", d)
	}
	return b.String()
}

// CheckerTmpfilesText is pairing n's tmpfiles.d file (§2): the folders of
// its checker, made at each boot before the path units start.
func CheckerTmpfilesText(n string) string {
	d := checker.Dir(n)
	return dLines(d, d+"/tmp", d+"/req", d+"/res", d+"/state", d+"/state/quarantine")
}

// CheckerSharedTmpfilesText is the shared file with the parent of every
// pairing's folder (§2). The parent is root's and 0700, like the folders
// below it (chosen; not in the spec).
func CheckerSharedTmpfilesText() string { return dLines(checker.BaseDir) }

// PolicyCheckTmpfilesText is the shared policy-check file (§2): the
// requests' folders under /run, and (0.1.6) /var/lib/vettid-policycheck for
// the pass's record and markers, which a reboot keeps. The parent is 0700 too
// (chosen; not in the spec).
func PolicyCheckTmpfilesText() string {
	return dLines(PolicyCheckDir, PolicyCheckDir+"/tmp", PolicyCheckDir+"/req", PolicyCheckDir+"/quarantine", PolicyCheckStateDir)
}
