package install

// The connector's systemd units on Linux (AGENT-LINUX-RUNTIME §3 and §4).
// The text is generated here and written by install (A5.6's installer
// part); it is plain text, so it is built and tested on every platform.

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// ProgramPath is the installed program on Linux, root-owned in a folder
// chain only root can change (AGENT-LINUX-RUNTIME §2).
const ProgramPath = "/usr/local/libexec/vettid-agent/vettid-agent"

// UnitDir is where the units are written.
const UnitDir = "/etc/systemd/system"

// ConnectorServiceUnit is the unit's name for pairing n's connector
// service.
func ConnectorServiceUnit(n string) string { return "vettid-agent-" + n + ".service" }

// ConnectorSocketUnit is the unit's name for pairing n's channel socket.
func ConnectorSocketUnit(n string) string { return "vettid-agent-" + n + ".socket" }

// RunHelperSocketUnit is the unit's name for pairing n's run helper's
// socket (§6).
func RunHelperSocketUnit(n string) string { return "vettid-runhelper-" + n + ".socket" }

// RunHelperServiceUnit is the unit's name for pairing n's run helper.
func RunHelperServiceUnit(n string) string { return "vettid-runhelper-" + n + ".service" }

// RunHelperSocketPath is the helper's socket, root:vettid-c-<h>, 0660
// (§2).
func RunHelperSocketPath(n string) string { return runhelper.SocketPath(n) }

// RunRootPath is the helper's run root: the mount point of a tmpfs in the
// helper's mount namespace only (§2, §6).
func RunRootPath(n string) string { return runhelper.RunRootPath(n) }

// ConnectorSocketText is the channel's socket unit (§3): systemd makes
// /run/vettid-agent/<n>.sock for the connector's account and the member's
// group, and hands it to the service.
func ConnectorSocketText(n string) string {
	return fmt.Sprintf(`[Socket]
ListenStream=%s
SocketUser=%s
SocketGroup=%s
SocketMode=0660
DirectoryMode=0755
Accept=no
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`, "/run/vettid-agent/"+n+".sock", channel.ConnectorUser(n), channel.MemberGroup(n))
}

// ConnectorServiceText is the connector service's unit (§4), started on
// demand by the socket. The hardening options are chosen, not in the
// spec's own text (§4, "The hardening is chosen").
func ConnectorServiceText(n string) string {
	c := channel.ConnectorUser(n)
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("[Unit]")
	w("Description=VettID agent connector (%s)", n)
	w("Requires=%s %s", ConnectorSocketUnit(n), RunHelperSocketUnit(n))
	w("After=%s %s", ConnectorSocketUnit(n), RunHelperSocketUnit(n))
	w("StartLimitIntervalSec=60")
	w("StartLimitBurst=3")
	w("")
	w("[Service]")
	w("Type=simple")
	w("User=%s", c)
	w("Group=%s", c)
	w("ExecStart=%s service --name %s", ProgramPath, n)
	w("StateDirectory=vettid-agent/%s", n)
	w("StateDirectoryMode=0700")
	w("LoadCredentialEncrypted=vettid-%s-data-key:/etc/vettid-agent/%s/data-key.cred", n, n)
	for _, l := range []string{
		"Restart=on-failure",
		"RestartSec=5",
		"UMask=0077",
	} {
		w("%s", l)
	}
	w("SyslogIdentifier=vettid-agent-%s", n)
	for _, l := range []string{
		"NoNewPrivileges=yes",
		"CapabilityBoundingSet=",
		"AmbientCapabilities=",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"PrivateDevices=yes",
		"ProtectProc=invisible",
		"ProtectKernelTunables=yes",
		"ProtectKernelModules=yes",
		"ProtectKernelLogs=yes",
		"ProtectControlGroups=yes",
		"ProtectClock=yes",
		"ProtectHostname=yes",
		"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"RestrictNamespaces=yes",
		"RestrictSUIDSGID=yes",
		"RestrictRealtime=yes",
		"LockPersonality=yes",
		"MemoryDenyWriteExecute=yes",
		"SystemCallArchitectures=native",
		"LimitCORE=1",
		"KeyringMode=private",
	} {
		w("%s", l)
	}
	return b.String()
}

// RunHelperSocketText is the helper's socket unit (§6): systemd makes
// /run/vettid-runhelper/<n>.sock for root and the connector's group.
//
// TriggerLimit*: every connection starts the helper, and the socket's own
// default (a few seconds, a small burst) would stop it sooner than the
// service's start limit does; both are thirty in a minute (chosen; not in
// the spec).
func RunHelperSocketText(n string) string {
	return fmt.Sprintf(`[Socket]
ListenStream=%s
SocketUser=root
SocketGroup=%s
SocketMode=0660
DirectoryMode=0755
Accept=no
RemoveOnStop=yes
TriggerLimitIntervalSec=60
TriggerLimitBurst=30

[Install]
WantedBy=sockets.target
`, RunHelperSocketPath(n), channel.ConnectorUser(n))
}

// HelperOptions are what the helper's unit takes from the computer it is
// written for (§6): whether the kernel takes `noswap` on a tmpfs
// (install probes it), and the member's home folder from /etc/passwd.
type HelperOptions struct {
	NoSwap bool
	// MemberHome, when it is outside /home, /root and /run/user (which
	// ProtectHome=yes already hides), is made inaccessible to runs; the
	// leading "-" keeps an absent NFS or autofs home from stopping the
	// helper. It must be a clean absolute path with no space or control
	// character, or the text is not made (HelperServiceText returns an
	// error).
	MemberHome string
	// KeptSockets are the Varlink sockets under /run/systemd/resolve that
	// install judged and found to keep (AGENT-LINUX-CHECKER §8): each is bound
	// back, read only, onto the resolver's folder the unit shows (the copy folder), with the "-" so
	// that a socket that is gone when the helper starts doesn't stop it. A
	// socket that is not kept is not bound, and so is not there for the helper
	// or the runs. Each must be a clean absolute path under the resolver's
	// folder, with no space or control character, or the text is not made.
	KeptSockets []string
}

// unitPathOK says whether p can be written into a unit's path list as it is.
func unitPathOK(p string) bool {
	return utf8.ValidString(p) && path.IsAbs(p) && path.Clean(p) == p && p != "/" && !strings.ContainsFunc(p, func(r rune) bool {
		return r <= ' ' || r == 0x7f || r == '%' || r == '$' || r == '\\' || r == '"' || r == '\''
	})
}

// boundPaths is the value of the line that binds back, with "-" so that a path
// that is not there (no resolved, no journald) does not stop the helper, what
// the unit shows of /run/systemd: the fixed ones, then the kept sockets.
func boundPaths(kept []string) string {
	var l []string
	for _, p := range append(slices.Clone(runhelper.JournalBound), kept...) {
		l = append(l, "-"+p)
	}
	return strings.Join(l, " ")
}

// homeHidden says whether ProtectHome=yes already hides home.
func homeHidden(home string) bool {
	for _, p := range []string{"/home", "/root", "/run/user"} {
		if home == p || strings.HasPrefix(home, p+"/") {
			return true
		}
	}
	return false
}

// RunHelperServiceText is the helper's service unit (§6). Runs are the
// helper's children and inherit its sandbox, so every option is chosen
// for runs: no RestrictAddressFamilies, no MemoryDenyWriteExecute, no
// RestrictNamespaces (§6, "No RestrictNamespaces="). It is an error if
// opt.MemberHome can't be written into a unit safely.
func RunHelperServiceText(n string, opt HelperOptions) (string, error) {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	home := opt.MemberHome
	if home != "" && !unitPathOK(home) {
		return "", errors.New("the member's home folder can't be written into a unit")
	}
	for _, s := range opt.KeptSockets {
		if !unitPathOK(s) {
			return "", fmt.Errorf("the socket %q to keep can't be written into a unit", s)
		}
		// Every other socket under /run/systemd is out of reach in the unit's
		// tmpfs already, so a kept one is a direct child of the resolver's
		// folder, whose name is a closed list of characters: a colon in a
		// name would be read as the separator of BindReadOnlyPaths= (source
		// and destination), and a name with more than the plain
		// characters is not one resolved makes.
		if !runhelper.ResolverSocketPath(s) {
			return "", fmt.Errorf("the socket %q is not a plain name (A-Z a-z 0-9 . _ -) directly under %s, where the unit binds back what install keeps", s, runhelper.ResolveDir)
		}
	}
	noswap := ""
	if opt.NoSwap {
		noswap = ",noswap"
	}
	w("[Unit]")
	w("Description=VettID agent run helper (%s)", n)
	w("Requires=%s", RunHelperSocketUnit(n))
	// After the folders of the checker and the policy check exist
	// (AGENT-LINUX-CHECKER §3.4).
	// And after resolved, if there is one, so that its folder is there when
	// the unit binds it (no Wants=: a computer without resolved is no
	// different, and a restart of resolved does not restart the helper).
	w("After=%s systemd-tmpfiles-setup.service systemd-resolved.service", RunHelperSocketUnit(n))
	// The helper exits after each connection, so every run is a start:
	// thirty in a minute (systemd's default is five in ten seconds). Past
	// that systemd stops the units, and the connector says so (chosen; not
	// in the spec).
	w("StartLimitIntervalSec=60")
	w("StartLimitBurst=30")
	w("")
	w("[Service]")
	w("Type=simple")
	w("ExecStart=%s runhelper --name %s", ProgramPath, n)
	for _, l := range []string{
		"Restart=on-failure",
		"RestartSec=5",
		"Delegate=yes",
		"KillMode=control-group",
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
		"TemporaryFileSystem=/dev/shm:mode=1777,size=256M",
	} {
		w("%s", l)
	}
	w("TemporaryFileSystem=%s:mode=0711,size=1G%s", RunRootPath(n), noswap)
	for _, l := range []string{
		"ProtectSystem=strict",
		// The folders the helper writes its checker requests to, without
		// "-": a missing one fails the start, and status names it
		// (AGENT-LINUX-CHECKER §3.4, §9).
		"ReadWritePaths=" + checker.Dir(n) + " " + PolicyCheckDir,
		"ProtectHome=yes",
		// Measured on systemd 255: with ProtectKernelTunables=yes,
		// ProtectSystem=strict leaves all of /run writable (/run/lock,
		// 1777, among it, which AGENT-LINUX-RUNTIME §6 says is read only
		// to runs; and /run/polkit-1, which the policy check judges). This
		// line makes /run read only; the folders in ReadWritePaths= above
		// stay writable (chosen; not in the spec).
		"ReadOnlyPaths=/run",
		// The system bus is out of reach of runs (and of the helper, which
		// needs none): systemd's polkit lets any account set linger for
		// itself over the bus, and a lingering account gets a user manager
		// outside the run's cgroup and sandbox that can keep the secret
		// past the run (chosen; not in the spec).
		"InaccessiblePaths=-/run/dbus",
		// systemd's own sockets are out of reach the same way, and so is
		// every other socket under /run/systemd (the Manager's Varlink
		// socket, the userdb services): /run/systemd is an empty read-only
		// tmpfs, with no "-": a unit that can't build it does not run.
		// InaccessiblePaths=-/run/systemd/private made systemd fail with 226
		// under SELinux (an AVC on mounting over the socket node), so the
		// folder is replaced instead of its entries hidden one by one
		// (chosen; not in the spec). The nodes the paths above are made
		// inaccessible with are bound back so that the helper can still
		// compare what shows at a hidden path with them (AGENT-LINUX-CHECKER
		// §8), with what runs need (AGENT-LINUX-RUNTIME §6): the journal's
		// three sockets and the resolver's
		// sockets that install kept, each by itself (runhelper.JournalBound).
		"TemporaryFileSystem=/run/systemd:ro",
		"BindReadOnlyPaths=/run/systemd/inaccessible",
		"BindReadOnlyPaths=" + boundPaths(opt.KeptSockets),
		// The helper, and only the helper, reads the group sources of
		// systemd's userdb: a view of the real folder in a folder of its own
		// (root's, 0700; the runs it starts are other accounts' and can't
		// enter), one per pairing, since systemd removes a RuntimeDirectory=
		// when its unit stops. No "-": a missing source fails the start. The
		// helper's reading of the view, and its refusal when the view is not
		// whole (checker.ReadGroupSources, with ViewUserdb), is in the same
		// change; runs see no userdb socket at all.
		// The same view holds resolved's own folder, which the helper copies
		// the two resolver files from before each run start, into a folder of
		// its own that is shown to runs, read only, as /run/systemd/resolve
		// (runhelper.ResolverCopy). The copy folder is made 0700 here and
		// 0755 by the helper at its start, before any run can exist; the
		// resolver's sockets that install kept are bound onto it by themselves
		// (above). "-": a computer without systemd-resolved has no folder.
		"RuntimeDirectory=" + strings.TrimPrefix(runhelper.ViewDir(n), "/run/") + " " + strings.TrimPrefix(runhelper.CopyDir(n), "/run/"),
		"RuntimeDirectoryMode=0700",
		"BindReadOnlyPaths=/run/systemd/userdb:" + runhelper.ViewUserdb(n),
		"BindReadOnlyPaths=-" + runhelper.ResolveDir + ":" + runhelper.ViewResolve(n),
		"BindReadOnlyPaths=" + runhelper.CopyDir(n) + ":" + runhelper.ResolveDir,
	} {
		w("%s", l)
	}
	if home != "" && !homeHidden(home) {
		w("InaccessiblePaths=-%s", home)
	}
	w("CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL")
	w("SyslogIdentifier=vettid-runhelper-%s", n)
	return b.String(), nil
}
