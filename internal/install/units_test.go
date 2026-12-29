package install

import (
	"os"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/channel"
)

// The goldens are written from AGENT-LINUX-RUNTIME §3 and §4, with HASH
// for the account hash of the pairing's name.
func golden(t *testing.T, file, n string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "HASH", channel.AccountHash(n))
}

func TestConnectorSocketUnitGolden(t *testing.T) {
	if got, want := ConnectorSocketText("work"), golden(t, "vettid-agent-work.socket", "work"); got != want {
		t.Errorf("socket unit:\n%s\nwant:\n%s", got, want)
	}
}

func TestConnectorServiceUnitGolden(t *testing.T) {
	if got, want := ConnectorServiceText("work"), golden(t, "vettid-agent-work.service", "work"); got != want {
		t.Errorf("service unit:\n%s\nwant:\n%s", got, want)
	}
}

// Another name changes every place the name or its hash appears, and
// nothing else.
func TestUnitsFollowTheName(t *testing.T) {
	for _, n := range []string{"a", "my-agent-2", strings.Repeat("z", 32)} {
		s := ConnectorServiceText(n)
		if want := strings.ReplaceAll(golden(t, "vettid-agent-work.service", n), "work", n); s != want {
			t.Errorf("%q: the unit differs from the golden with the name replaced", n)
		}
		if got := ConnectorSocketText(n); got != strings.ReplaceAll(golden(t, "vettid-agent-work.socket", n), "work", n) {
			t.Errorf("%q: the socket unit differs from the golden with the name replaced", n)
		}
	}
	if ConnectorServiceUnit("x") != "vettid-agent-x.service" || ConnectorSocketUnit("x") != "vettid-agent-x.socket" || RunHelperSocketUnit("x") != "vettid-runhelper-x.socket" {
		t.Error("unit names")
	}
}

// The hardening the service never loosens (§4): none of these is ever
// dropped from the text, whatever else changes.
func TestServiceUnitKeepsItsGuards(t *testing.T) {
	s := ConnectorServiceText("work")
	for _, l := range []string{"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "ProtectSystem=strict", "MemoryDenyWriteExecute=yes",
		"LimitCORE=1", "StateDirectoryMode=0700", "UMask=0077", "KeyringMode=private", "Restart=on-failure", "StartLimitBurst=3"} {
		if !strings.Contains(s, "\n"+l+"\n") {
			t.Errorf("the service unit has no %s", l)
		}
	}
}

// The helper's units, written from AGENT-LINUX-RUNTIME §6.
func TestRunHelperUnitGoldens(t *testing.T) {
	if got, want := RunHelperSocketText("work"), golden(t, "vettid-runhelper-work.socket", "work"); got != want {
		t.Errorf("socket unit:\n%s\nwant:\n%s", got, want)
	}
	got, err := RunHelperServiceText("work", HelperOptions{NoSwap: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := golden(t, "vettid-runhelper-work.service", "work"); got != want {
		t.Errorf("service unit:\n%s\nwant:\n%s", got, want)
	}
	for _, n := range []string{"a", "my-agent-2"} {
		g, _ := RunHelperServiceText(n, HelperOptions{NoSwap: true})
		if want := strings.ReplaceAll(golden(t, "vettid-runhelper-work.service", n), "work", n); g != want {
			t.Errorf("%q: the helper's unit differs from the golden with the name replaced", n)
		}
	}
	if RunHelperServiceUnit("x") != "vettid-runhelper-x.service" {
		t.Error("unit name")
	}
}

// What a run needs is never taken away by a later edit of the helper's
// unit, and what protects the host is never dropped (§6).
func TestRunHelperUnitOptions(t *testing.T) {
	s, _ := RunHelperServiceText("work", HelperOptions{})
	if strings.Contains(s, "noswap") {
		t.Error("noswap without the probe")
	}
	for _, bad := range []string{"RestrictAddressFamilies", "MemoryDenyWriteExecute", "RestrictNamespaces", "ProtectControlGroups", "ProtectProc", "ProcSubset", "PrivateUsers", "PrivatePIDs", "AmbientCapabilities"} {
		if strings.Contains(s, bad) {
			t.Errorf("the helper's unit has %s: runs inherit it", bad)
		}
	}
	for _, l := range []string{"Delegate=yes", "NoNewPrivileges=yes", "KillMode=control-group", "PrivateTmp=yes", "PrivateIPC=yes", "PrivateDevices=yes", "LimitCORE=1", "KeyringMode=private", "ProtectSystem=strict", "ProtectHome=yes", "ReadOnlyPaths=/run", "ReadWritePaths=/run/vettid-checker/work /run/vettid-policycheck", "After=vettid-runhelper-work.socket systemd-tmpfiles-setup.service systemd-resolved.service", "InaccessiblePaths=-/run/dbus",
		"TemporaryFileSystem=/run/systemd:ro", "BindReadOnlyPaths=/run/systemd/inaccessible", "BindReadOnlyPaths=-/run/systemd/journal/dev-log -/run/systemd/journal/socket -/run/systemd/journal/stdout",
		"RuntimeDirectory=vettid-runhelper-work-view vettid-runhelper-work-copy", "RuntimeDirectoryMode=0700", "BindReadOnlyPaths=/run/systemd/userdb:/run/vettid-runhelper-work-view/userdb",
		"BindReadOnlyPaths=-/run/systemd/resolve:/run/vettid-runhelper-work-view/resolve", "BindReadOnlyPaths=/run/vettid-runhelper-work-copy:/run/systemd/resolve"} {
		if !strings.Contains(s, "\n"+l+"\n") {
			t.Errorf("the helper's unit has no %s", l)
		}
	}
	// A home outside the folders ProtectHome hides is made inaccessible.
	if s, err := RunHelperServiceText("work", HelperOptions{MemberHome: "/var/home/alice"}); err != nil || !strings.Contains(s, "\nInaccessiblePaths=-/var/home/alice\n") {
		t.Errorf("a home outside /home: %v\n%s", err, s)
	}
	for _, home := range []string{"/home/alice", "/root", "/run/user/1000", ""} {
		if s, err := RunHelperServiceText("work", HelperOptions{MemberHome: home}); err != nil || strings.Contains(s, "InaccessiblePaths=-/home") || strings.Contains(s, "InaccessiblePaths=-/root") || strings.Count(s, "InaccessiblePaths") != 1 {
			t.Errorf("home %q: %v", home, err)
		}
	}
	for _, home := range []string{"relative", "/a b", "/a\nExecStart=/bin/sh", "/a/../b", "/home/../etc", "/", "/srv/%h", "/srv/$x"} {
		if _, err := RunHelperServiceText("work", HelperOptions{MemberHome: home}); err == nil {
			t.Errorf("home %q accepted", home)
		}
	}
}

// unitOptionsThatHideNothing are the unit's options that change neither
// what the helper can see nor where: any other option is a failing test
// until the check's list has been looked at.
var unitOptionsThatHideNothing = map[string]bool{
	"After": true, "CapabilityBoundingSet": true, "Delegate": true, "Description": true, "ExecStart": true,
	"KeyringMode": true, "KillMode": true, "LimitCORE": true, "LockPersonality": true, "NoNewPrivileges": true,
	"PrivateIPC": true, "ProtectClock": true, "ProtectHostname": true, "ProtectKernelLogs": true,
	"ProtectKernelModules": true, "ProtectKernelTunables": true, "Requires": true, "Restart": true,
	"RestartSec": true, "RestrictRealtime": true, "RestrictSUIDSGID": true, "StartLimitBurst": true,
	"StartLimitIntervalSec": true, "SyslogIdentifier": true, "SystemCallErrorNumber": true,
	"SystemCallFilter": true, "Type": true, "UMask": true,
	// The binds show again what the tmpfs over /run/systemd hides (the
	// journal, notify, resolve and the view of the userdb sockets, and the
	// empty nodes); the check's list keeps all of /run/systemd as hidden, which
	// only leaves more unread. The view's folder is root's alone.
	"BindReadOnlyPaths": true, "RuntimeDirectory": true, "RuntimeDirectoryMode": true,
}

// hiddenByUnit derives the paths a unit text hides, and the problems it
// finds: an option the derivation does not know is one.
func hiddenByUnit(text string) (got map[string]bool, problems []string) {
	got = map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch k {
		case "ProtectHome":
			if v != "yes" {
				// read-only and tmpfs hide differently: the list needs a look.
				problems = append(problems, "ProtectHome="+v+" is not one the check's list accounts for")
			}
			got["/home"], got["/root"], got["/run/user"] = true, true, true
		case "PrivateDevices":
			if v == "yes" {
				got["/dev"] = true
			}
		case "PrivateTmp":
			if v == "yes" || v == "true" {
				got["/tmp"], got["/var/tmp"] = true, true
			}
		case "InaccessiblePaths", "TemporaryFileSystem":
			for _, f := range strings.Fields(v) {
				p, _, _ := strings.Cut(strings.TrimPrefix(f, "-"), ":")
				if p != RunRootPath("work") {
					got[p] = true
				}
			}
		case "ProtectSystem", "ReadOnlyPaths", "ReadWritePaths":
			// Read-only and writable paths stay readable.
		default:
			if !unitOptionsThatHideNothing[k] {
				// Any other option may change what the unit sees: the
				// list must be looked at before one is added.
				problems = append(problems, "the unit has "+k+", which the check's list does not account for")
			}
		}
	}
	return got, problems
}

// An option the derivation does not know fails it, whether or not it is
// one that hides a path.
func TestHiddenByUnitFailsOnAnUnknownOption(t *testing.T) {
	for _, opt := range []string{"PrivateNetwork=yes", "ProtectProc=invisible", "BindPaths=/x", "SomeNewOption=1"} {
		if _, problems := hiddenByUnit("[Service]\nType=simple\n" + opt + "\n"); len(problems) != 1 {
			t.Errorf("%s: %v", opt, problems)
		}
	}
	if _, problems := hiddenByUnit("[Service]\nType=simple\nUMask=0077\n"); len(problems) != 0 {
		t.Errorf("%v", problems)
	}
}

// A socket under /run/systemd is out of reach in the unit's tmpfs unless it is
// bound back, and only the resolver's kept sockets are: one elsewhere is an
// error, and one under the resolver's folder is bound after the fixed paths,
// by itself and not as a folder.
func TestRunHelperUnitKeptSocketsAreBound(t *testing.T) {
	for _, p := range []string{"/run/systemd/io.systemd.Manager", "/run/systemd/userdb/io.systemd.DynamicUser", "/run/systemd/journal/io.systemd.journal", "/run/systemd/private", "/run/systemd/resolved", "/run/systemd/resolve"} {
		if _, err := RunHelperServiceText("work", HelperOptions{KeptSockets: []string{p}}); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	s, err := RunHelperServiceText("work", HelperOptions{KeptSockets: []string{"/run/systemd/resolve/io.systemd.Resolve", "/run/systemd/resolve/io.systemd.Foo"}})
	if err != nil || !strings.Contains(s, "-/run/systemd/journal/stdout -/run/systemd/resolve/io.systemd.Resolve -/run/systemd/resolve/io.systemd.Foo\n") ||
		strings.Contains(s, "-/run/systemd/resolve ") || strings.Contains(s, "-/run/systemd/journal ") || strings.Count(s, "InaccessiblePaths") != 1 {
		t.Errorf("%v\n%s", err, s)
	}
}

// A kept resolver socket is a plain name directly under the resolver's folder:
// A-Z a-z 0-9 . _ - only. A colon in a name would be read as the separator of
// BindReadOnlyPaths= (source and destination), a "/" is a deeper path, and
// the rest is not a name resolved makes; each is refused before any text.
func TestRunHelperUnitKeptSocketNamesAreAClosedList(t *testing.T) {
	for _, n := range []string{"a:b", "a:/etc/shadow", "a b", "a,b", "a;b", "a\tb", "a*", "a?b", "a[b]", "a=b", "a@b", "a+b", "a~b", "a#b", "a&b", "a|b", "a(b)", "a<b>", "é", "a\x00b", "..", ".", "", "x/y", "a:b/c"} {
		if _, err := RunHelperServiceText("work", HelperOptions{KeptSockets: []string{"/run/systemd/resolve/" + n}}); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
	for _, n := range []string{"io.systemd.Resolve", "a_b-C.9", "A", "..a", "a.."} {
		if _, err := RunHelperServiceText("work", HelperOptions{KeptSockets: []string{"/run/systemd/resolve/" + n}}); err != nil {
			t.Errorf("%q refused: %v", n, err)
		}
	}
}

// What the helper's unit hides from it is what the administrator check
// treats as unreadable (admincheck.UnitHidden): the list is derived here
// from the unit's own options, so a new option that hides a path is a
// failing test until the list has it. The helper's own run root is the
// unit's, and no input lives there.
func TestHelperUnitHiddenPathsAreTheChecksList(t *testing.T) {
	text, err := RunHelperServiceText("work", HelperOptions{NoSwap: true})
	if err != nil {
		t.Fatal(err)
	}
	got, problems := hiddenByUnit(text)
	for _, p := range problems {
		t.Error(p)
	}
	want := map[string]bool{}
	for _, p := range admincheck.UnitHidden {
		want[p] = true
	}
	for p := range got {
		if !want[p] {
			t.Errorf("the unit hides %s and the check's list does not have it", p)
		}
	}
	for p := range want {
		if !got[p] {
			t.Errorf("the check's list has %s and the unit does not hide it", p)
		}
	}
}
