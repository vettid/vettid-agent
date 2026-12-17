package install

// The connector's systemd units on Linux (AGENT-LINUX-RUNTIME §3 and §4).
// The text is generated here and written by install (A5.6's installer
// part); it is plain text, so it is built and tested on every platform.

import (
	"fmt"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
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
// socket (§6; the helper itself comes with a later part).
func RunHelperSocketUnit(n string) string { return "vettid-runhelper-" + n + ".socket" }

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
