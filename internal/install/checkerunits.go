package install

// The checker oneshot's units and the two tmpfiles.d files, and their
// writing and removal on Linux (AGENT-LINUX-CHECKER §2, §3.5, §3.6, §7).
// The text is generated here and is plain text, so it is built and tested
// on every platform; the writing (checkerfiles.go) takes its folders and
// its commands from a Host, so it is tested on every platform too.

import (
	"fmt"
	"strings"

	"github.com/vettid/vettid-agent/internal/checker"
)

// TmpfilesDir is where the tmpfiles.d files are written.
const TmpfilesDir = "/etc/tmpfiles.d"

// PolicyCheckDir is the shared policy-check requests' folder (§2).
const PolicyCheckDir = "/run/vettid-policycheck"

// The shared files of §2: the first install adds them, the last uninstall
// removes them.
const (
	// CheckerSharedTmpfiles is the file with the parent /run/vettid-checker.
	CheckerSharedTmpfiles = "vettid-checker.conf"
	// PolicyCheckTmpfiles is the file with /run/vettid-policycheck and its
	// folders.
	PolicyCheckTmpfiles = "vettid-policycheck.conf"
	// PolicyCheckReqPathUnit watches the policy-check requests' folder.
	PolicyCheckReqPathUnit = "vettid-policycheck-req.path"
	// PolicyCheckServiceUnit is the policy-check oneshot (AGENT-LINUX-RUNTIME
	// §2) that PolicyCheckReqPathUnit starts. It is not written here.
	PolicyCheckServiceUnit = "vettid-agent-polkitcheck.service"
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

// pathText is a path unit that starts a oneshot when a folder is not
// empty. No MakeDirectory= (§2); the trigger limit is written out, not
// left to the default (§3.5).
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

// PolicyCheckReqPathText is the shared policy-check requests' watch
// (§2, §3.6). Its trigger limit is the checker path unit's (chosen; not in
// the spec).
func PolicyCheckReqPathText() string {
	return pathText("VettID agent policy-check requests", PolicyCheckDir+"/req", PolicyCheckServiceUnit)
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

// PolicyCheckTmpfilesText is the shared policy-check requests' file (§2).
// The parent is 0700 too (chosen; not in the spec).
func PolicyCheckTmpfilesText() string {
	return dLines(PolicyCheckDir, PolicyCheckDir+"/tmp", PolicyCheckDir+"/req", PolicyCheckDir+"/quarantine")
}
