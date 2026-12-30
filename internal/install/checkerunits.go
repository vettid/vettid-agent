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
	PolicyCheckPathUnit    = "vettid-policycheck.path"
	PolicyCheckReqPathUnit = "vettid-policycheck-req.path"
	// PolicyCheckTimerUnit starts the service once at boot (CHECKER §3.6).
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

// PolicyCheckWatchText is vettid-policycheck.path (AGENT-LINUX-RUNTIME
// §2): the policy check runs again when polkit's inputs change. PathChanged=
// on the actions and rules.d folders and polkitd.conf under each of
// polkit's folders, and on /etc/subgid and /etc/nsswitch.conf (the subgid
// scan, §11.4). No MakeDirectory=: it would make every watched path that is
// missing, which would change what polkitd reads (AGENT-LINUX-CHECKER §2). The
// trigger limit is written out, as the other path units' is.
//
// Also watched: each of the allowed helper programs (checker.HelperPrograms,
// a fixed list).
//
// The unit also watches /etc/alternatives (checker.AlternativesDir), always:
// a link in an actions folder may lead through one link there (Debian's
// firewalld does), and update-alternatives retargets it without touching a
// polkit folder. Where the folder is absent systemd watches /etc, the nearest
// parent, but starts the unit only when the path itself appears (measured:
// seven other changes in /etc started no pass, and creating the folder started
// one), so the line costs nothing there and a folder that appears later is
// watched at once. The package check counts such a link only when the unit it
// runs under has this line (chosen; not in the spec).
//
// It is "" if a helper's path can't be held by a unit file (the list is fixed
// and none is such, a test says so); the unit is written by
// policyCheckWatchUnit, which refuses with an error instead.
func PolicyCheckWatchText() string {
	t, _ := policyCheckWatchText(checker.HelperPrograms())
	return t
}

// policyCheckWatchUnit is the text of the unit for writing it: an error if a
// helper's path can't be held (it is never left out silently).
func policyCheckWatchUnit() (string, error) {
	return policyCheckWatchText(checker.HelperPrograms())
}

// policyCheckWatchText is PolicyCheckWatchText for the given helper programs
// (tests give their own). A helper whose path a unit file can't hold is an
// error: a program left out of the watch would go unseen.
func policyCheckWatchText(helpers []string) (string, error) {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=VettID agent policy check triggers")
	w("")
	w("[Path]")
	for _, base := range polkitBases {
		for _, e := range []string{"actions", "rules.d", "polkitd.conf"} {
			w("PathChanged=%s/%s", base, e)
		}
	}
	for _, p := range helpers {
		v, ok := unitPathValue(p)
		if !ok {
			return "", fmt.Errorf("the policy check's path unit can't hold the helper path %q", p)
		}
		w("PathChanged=%s", v)
	}
	w("PathChanged=%s", checker.AlternativesDir)
	w("PathChanged=/etc/subgid")
	w("PathChanged=/etc/nsswitch.conf")
	// The group sources (§11.4, "Group sources"): the five userdb folders,
	// the services of systemd's userdb, nscd's and sssd's folders. systemd
	// watches the nearest existing parent of one that is absent.
	for _, p := range checker.GroupSourceWatch {
		w("PathChanged=%s", p)
	}
	w("TriggerLimitIntervalSec=2s")
	w("TriggerLimitBurst=200")
	w("")
	w("[Install]")
	w("WantedBy=paths.target")
	return b.String(), nil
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
//     writes, and a margin so that systemd's kill never comes before the
//     pass's own end;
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
// the service once, 2 minutes after boot, with no repeat, so that nothing
// waits for the pass. A timer enabled long after boot would fire at once, so
// install starts a pass itself and does not start the timer.
func PolicyCheckTimerText() string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=VettID agent policy check at boot")
	w("")
	w("[Timer]")
	w("OnBootSec=2min")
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

// unitPathValue is p as the value of PathChanged= in a unit file, and false
// for a path the unit file can't hold. Measured on systemd 255 to 259: the
// value is the rest of the line, so a space is plain; `%` is a specifier and
// is written `%%`; a backslash is plain, except as the last character of the
// line, which continues the line, so a path ending in one can't be written;
// leading or trailing white space is cut off, so a path with it can't be
// written either; a quote is plain text, not quoting.
func unitPathValue(p string) (string, bool) {
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" || strings.HasSuffix(p, `\`) || strings.TrimSpace(p) != p {
		return "", false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return strings.ReplaceAll(p, "%", "%%"), true
}
