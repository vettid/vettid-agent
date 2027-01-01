package polkitscan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The loaded rules files of six stock desktops, as a real pass over a stock
// install of each in a VM found them (testdata/stock/SOURCE.md, "The six
// desktops of the real pass"): the folder, the name polkit loads the file
// under, and the fixture that holds its bytes (for a link, the target's).
type desktopFile struct{ dir, name, fixture string }

type desktop struct {
	name, dist string
	loaded     int // files the VM had loaded
	verdict    Verdict
	reason     Reason
	files      []desktopFile
}

var realPassDesktops = []desktop{
	{name: "Ubuntu 26.04", dist: "ubuntu-26.04", loaded: 23, verdict: Undecided, reason: ReasonParse, files: []desktopFile{
		{"/usr/share", "10-systemd-logind-root-ignore-inhibitors.rules", "ubuntu-26.04/systemd/10-systemd-logind-root-ignore-inhibitors.rules.example"},
		{"/usr/share", "20-gdm.rules", "ubuntu-26.04/gdm3/20-gdm.rules"},
		{"/usr/share", "20-gnome-initial-setup.rules", "ubuntu-26.04/gnome-initial-setup/20-gnome-initial-setup.rules"},
		{"/usr/share", "20-gnome-remote-desktop.rules", "ubuntu-26.04/gnome-remote-desktop/20-gnome-remote-desktop.rules"},
		{"/usr/share", "49-ubuntu-admin.rules", "ubuntu-26.04/polkitd/49-ubuntu-admin.rules"},
		{"/usr/share", "50-default.rules", "ubuntu-26.04/polkitd/50-default.rules"},
		{"/usr/share", "60-libvirt.rules", "ubuntu-26.04/libvirt-daemon-common/60-libvirt.rules"},
		{"/usr/share", "com.endlessm.ParentalControls.rules", "ubuntu-26.04/libmalcontent-common/com.endlessm.ParentalControls.rules"},
		{"/usr/share", "com.ubuntu.desktop.rules", "ubuntu-26.04/policykit-desktop-privileges/com.ubuntu.desktop.rules"},
		{"/usr/share", "empower.rules", "ubuntu-26.04/systemd/empower.rules"},
		{"/usr/share", "gamemode.rules", "ubuntu-26.04/gamemode-daemon/gamemode.rules"},
		{"/usr/share", "gnome-control-center.rules", "ubuntu-26.04/gnome-control-center-data/gnome-control-center.rules"},
		{"/usr/share", "org.a11y.brlapi.rules", "ubuntu-26.04/brltty/org.a11y.brlapi.rules"},
		{"/usr/share", "org.freedesktop.Flatpak.rules", "ubuntu-26.04/flatpak/org.freedesktop.Flatpak.rules"},
		{"/usr/share", "org.freedesktop.GeoClue2.rules", "ubuntu-26.04/geoclue-2.0/org.freedesktop.GeoClue2.rules"},
		{"/usr/share", "org.freedesktop.NetworkManager.rules", "ubuntu-26.04/network-manager/org.freedesktop.NetworkManager.rules"},
		{"/usr/share", "org.freedesktop.bolt.rules", "ubuntu-26.04/bolt/org.freedesktop.bolt.rules"},
		{"/usr/share", "org.freedesktop.fwupd.rules", "ubuntu-26.04/fwupd/org.freedesktop.fwupd.rules"},
		{"/usr/share", "org.freedesktop.packagekit.rules", "ubuntu-26.04/packagekit/org.freedesktop.packagekit.rules"},
		{"/usr/share", "org.gtk.vfs.file-operations.rules", "ubuntu-26.04/gvfs-backends/org.gtk.vfs.file-operations.rules"},
		{"/usr/share", "sssd-pcsc.rules", "ubuntu-26.04/sssd-common/sssd-pcsc.rules"},
		{"/usr/share", "sssd-realmd.rules", "ubuntu-26.04/sssd-common/sssd-realmd.rules"},
		{"/usr/share", "systemd-networkd.rules", "ubuntu-26.04/systemd/systemd-networkd.rules"},
	}},
	{name: "Fedora 44", dist: "fedora-44", loaded: 24, verdict: Undecided, reason: ReasonParse, files: []desktopFile{
		{"/etc", "49-polkit-pkla-compat.rules", "fedora-44/polkit-pkla-compat/49-polkit-pkla-compat.rules"},
		{"/usr/share", "20-gdm.rules", "fedora-44/gdm/20-gdm.rules"},
		{"/usr/share", "20-gnome-initial-setup.rules", "fedora-44/gnome-initial-setup/20-gnome-initial-setup.rules"},
		{"/usr/share", "20-gnome-remote-desktop.rules", "fedora-44/gnome-remote-desktop/20-gnome-remote-desktop.rules"},
		{"/usr/share", "50-default.rules", "fedora-44/polkit/50-default.rules"},
		{"/usr/share", "50-libvirt.rules", "fedora-44/libvirt-daemon-common/50-libvirt.rules"},
		{"/usr/share", "com.endlessm.ParentalControls.rules", "fedora-44/malcontent/com.endlessm.ParentalControls.rules"},
		{"/usr/share", "empower.rules", "fedora-44/systemd/empower.rules"},
		{"/usr/share", "gamemode.rules", "fedora-44/gamemode/gamemode.rules"},
		{"/usr/share", "gnome-control-center.rules", "fedora-44/gnome-control-center/gnome-control-center.rules"},
		{"/usr/share", "org.a11y.brlapi.rules", "fedora-44/brltty/org.a11y.brlapi.rules"},
		{"/usr/share", "org.fedoraproject.thirdparty.rules", "fedora-44/fedora-third-party/org.fedoraproject.thirdparty.rules"},
		{"/usr/share", "org.freedesktop.bolt.rules", "fedora-44/bolt/org.freedesktop.bolt.rules"},
		{"/usr/share", "org.freedesktop.Flatpak.rules", "fedora-44/flatpak/org.freedesktop.Flatpak.rules"},
		{"/usr/share", "org.freedesktop.fwupd.rules", "fedora-44/fwupd/org.freedesktop.fwupd.rules"},
		{"/usr/share", "org.freedesktop.GeoClue2.rules", "fedora-44/geoclue2/org.freedesktop.GeoClue2.rules"},
		{"/usr/share", "org.freedesktop.NetworkManager.rules", "fedora-44/NetworkManager/org.freedesktop.NetworkManager.rules"},
		{"/usr/share", "org.freedesktop.packagekit.rules", "fedora-44/PackageKit/org.freedesktop.packagekit.rules"},
		{"/usr/share", "org.freedesktop.upower.rules", "fedora-44/upower/org.freedesktop.upower.rules"},
		{"/usr/share", "org.gtk.vfs.file-operations.rules", "fedora-44/gvfs/org.gtk.vfs.file-operations.rules"},
		{"/usr/share", "org.rpm.dnf.v0.rules", "fedora-44/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules"},
		{"/usr/share", "sssd-pcsc.rules", "fedora-44/sssd-common/sssd-pcsc.rules"},
		{"/usr/share", "sssd-realmd.rules", "fedora-44/sssd-common/sssd-realmd.rules"},
		{"/usr/share", "systemd-networkd.rules", "fedora-44/systemd-networkd/systemd-networkd.rules"},
	}},
	{name: "Fedora 45", dist: "fedora-45", loaded: 18, verdict: None, reason: "", files: []desktopFile{
		{"/usr/share", "20-gnome-remote-desktop.rules", "fedora-45/gnome-remote-desktop/20-gnome-remote-desktop.rules"},
		{"/usr/share", "50-default.rules", "fedora-45/polkit/50-default.rules"},
		{"/usr/share", "50-libvirt.rules", "fedora-45/libvirt-daemon-common/50-libvirt.rules"},
		{"/usr/share", "com.endlessm.ParentalControls.rules", "fedora-45/malcontent/com.endlessm.ParentalControls.rules"},
		{"/usr/share", "empower.rules", "fedora-45/systemd/empower.rules"},
		{"/usr/share", "gnome-control-center.rules", "fedora-45/gnome-control-center/gnome-control-center.rules"},
		{"/usr/share", "org.freedesktop.bolt.rules", "fedora-45/bolt/org.freedesktop.bolt.rules"},
		{"/usr/share", "org.freedesktop.Flatpak.rules", "fedora-45/flatpak/org.freedesktop.Flatpak.rules"},
		{"/usr/share", "org.freedesktop.fwupd.rules", "fedora-45/fwupd/org.freedesktop.fwupd.rules"},
		{"/usr/share", "org.freedesktop.GeoClue2.rules", "fedora-45/geoclue2/org.freedesktop.GeoClue2.rules"},
		{"/usr/share", "org.freedesktop.NetworkManager.rules", "fedora-45/NetworkManager/org.freedesktop.NetworkManager.rules"},
		{"/usr/share", "org.freedesktop.packagekit.rules", "fedora-45/PackageKit/org.freedesktop.packagekit.rules"},
		{"/usr/share", "org.freedesktop.upower.rules", "fedora-45/upower/org.freedesktop.upower.rules"},
		{"/usr/share", "org.gtk.vfs.file-operations.rules", "fedora-45/gvfs/org.gtk.vfs.file-operations.rules"},
		{"/usr/share", "org.rpm.dnf.v0.rules", "fedora-45/dnf5daemon-server-polkit/org.rpm.dnf.v0.rules"},
		{"/usr/share", "sssd-pcsc.rules", "fedora-45/sssd-common-2.13.1-7.fc45/sssd-pcsc.rules"},
		{"/usr/share", "sssd-realmd.rules", "fedora-45/sssd-common/sssd-realmd.rules"},
		{"/usr/share", "systemd-networkd.rules", "fedora-45/systemd-networkd/systemd-networkd.rules"},
	}},
	{name: "AlmaLinux 10", dist: "almalinux-10", loaded: 5, verdict: None, reason: "", files: []desktopFile{
		{"/usr/share", "50-default.rules", "almalinux-10/polkit/50-default.rules"},
		{"/usr/share", "org.freedesktop.fwupd.rules", "almalinux-10/fwupd/org.freedesktop.fwupd.rules"},
		{"/usr/share", "org.freedesktop.NetworkManager.rules", "almalinux-10/NetworkManager/org.freedesktop.NetworkManager.rules"},
		{"/usr/share", "sssd-pcsc.rules", "almalinux-10/sssd-common/sssd-pcsc.rules"},
		{"/usr/share", "sssd-realmd.rules", "almalinux-10/sssd-common/sssd-realmd.rules"},
	}},
	{name: "Debian 13", dist: "debian-13", loaded: 14, verdict: None, reason: "", files: []desktopFile{
		{"/usr/share", "20-gdm.rules", "debian-13/gdm3/20-gdm.rules"},
		{"/usr/share", "20-gnome-remote-desktop.rules", "debian-13/gnome-remote-desktop/20-gnome-remote-desktop.rules"},
		{"/usr/share", "50-default.rules", "debian-13/polkitd/50-default.rules"},
		{"/usr/share", "60-libvirt.rules", "debian-13/libvirt-daemon-common/60-libvirt.rules"},
		{"/usr/share", "com.endlessm.ParentalControls.rules", "debian-13/malcontent/com.endlessm.ParentalControls.rules"},
		{"/usr/share", "gnome-control-center.rules", "debian-13/gnome-control-center-data/gnome-control-center.rules"},
		{"/usr/share", "org.freedesktop.Flatpak.rules", "debian-13/flatpak/org.freedesktop.Flatpak.rules"},
		{"/usr/share", "org.freedesktop.GeoClue2.rules", "debian-13/geoclue-2.0/org.freedesktop.GeoClue2.rules"},
		{"/usr/share", "org.freedesktop.NetworkManager.rules", "debian-13/network-manager/org.freedesktop.NetworkManager.rules"},
		{"/usr/share", "org.freedesktop.bolt.rules", "debian-13/bolt/org.freedesktop.bolt.rules"},
		{"/usr/share", "org.freedesktop.fwupd.rules", "debian-13/fwupd/org.freedesktop.fwupd.rules"},
		{"/usr/share", "org.freedesktop.packagekit.rules", "debian-13/packagekit/org.freedesktop.packagekit.rules"},
		{"/usr/share", "org.gtk.vfs.file-operations.rules", "debian-13/gvfs-backends/org.gtk.vfs.file-operations.rules"},
		{"/usr/share", "systemd-networkd.rules", "debian-13/systemd/systemd-networkd.rules"},
	}},
	{name: "Ubuntu 24.04", dist: "ubuntu-24.04", loaded: 18, verdict: None, reason: "", files: []desktopFile{
		{"/usr/share", "20-gnome-initial-setup.rules", "ubuntu-24.04/gnome-initial-setup/20-gnome-initial-setup.rules"},
		{"/usr/share", "20-gnome-remote-desktop.rules", "ubuntu-24.04/gnome-remote-desktop/20-gnome-remote-desktop.rules"},
		{"/usr/share", "49-ubuntu-admin.rules", "ubuntu-24.04/polkitd/49-ubuntu-admin.rules"},
		{"/usr/share", "50-default.rules", "ubuntu-24.04/polkitd/50-default.rules"},
		{"/usr/share", "60-libvirt.rules", "ubuntu-24.04/libvirt-daemon-system/60-libvirt.rules"},
		{"/usr/share", "com.ubuntu.desktop.rules", "ubuntu-24.04/policykit-desktop-privileges/com.ubuntu.desktop.rules"},
		{"/usr/share", "gamemode.rules", "ubuntu-24.04/gamemode-daemon/gamemode.rules"},
		{"/usr/share", "gnome-control-center.rules", "ubuntu-24.04/gnome-control-center-data/gnome-control-center.rules"},
		{"/usr/share", "org.a11y.brlapi.rules", "ubuntu-24.04/brltty/org.a11y.brlapi.rules"},
		{"/usr/share", "org.freedesktop.Flatpak.rules", "ubuntu-24.04/flatpak/org.freedesktop.Flatpak.rules"},
		{"/usr/share", "org.freedesktop.GeoClue2.rules", "ubuntu-24.04/geoclue-2.0/org.freedesktop.GeoClue2.rules"},
		{"/usr/share", "org.freedesktop.NetworkManager.rules", "ubuntu-24.04/network-manager/org.freedesktop.NetworkManager.rules"},
		{"/usr/share", "org.freedesktop.bolt.rules", "ubuntu-24.04/bolt/org.freedesktop.bolt.rules"},
		{"/usr/share", "org.freedesktop.fwupd.rules", "ubuntu-24.04/fwupd/org.freedesktop.fwupd.rules"},
		{"/usr/share", "org.freedesktop.packagekit.rules", "ubuntu-24.04/packagekit/org.freedesktop.packagekit.rules"},
		{"/usr/share", "org.gtk.vfs.file-operations.rules", "ubuntu-24.04/gvfs-backends/org.gtk.vfs.file-operations.rules"},
		{"/usr/share", "sssd-pcsc.rules", "ubuntu-24.04/sssd-common/sssd-pcsc.rules"},
		{"/usr/share", "systemd-networkd.rules", "ubuntu-24.04/systemd/systemd-networkd.rules"},
	}},
}

func desktopFolder(t *testing.T, d string) string {
	t.Helper()
	switch d {
	case "/etc":
		return etc
	case "/usr/share":
		return usr
	}
	t.Fatalf("unknown folder %s", d)
	return ""
}

func TestStockDesktopsOfTheRealPass(t *testing.T) {
	if len(realPassDesktops) != 6 {
		t.Fatalf("%d desktops", len(realPassDesktops))
	}
	for _, d := range realPassDesktops {
		if len(d.files) != d.loaded {
			t.Errorf("%s: %d files in the table, the VM had %d loaded", d.name, len(d.files), d.loaded)
		}
		m := newMem()
		for _, f := range d.files {
			m.put(desktopFolder(t, f.dir), f.name, string(stockText(t, f.fixture)))
		}
		v, r := ScanRules(m, DefaultDirs(""))
		if v != d.verdict || (v == Undecided && r != d.reason) {
			t.Errorf("%s: %s, want %s (%s)", d.name, Describe(v, r), d.verdict, d.reason)
		}
		// each file completes: none, a proved grant, or an undecided about its content
		for _, f := range d.files {
			v, r := ScanFile(f.name, stockText(t, f.fixture))
			ok := v == None ||
				(v == Found && (r == ReasonAbsence || r == ReasonEarlyReturn)) ||
				(v == Undecided && slices.Contains(ContentReasons, r))
			if !ok {
				t.Errorf("%s %s/%s: %s does not complete", d.name, f.dir, f.name, Describe(v, r))
			}
		}
	}
}

var polkitResult = regexp.MustCompile(`polkit\.Result\.([A-Z_]+)`)

// oneTokenNone are the changes of one polkit.Result.<X> (X not YES) to
// polkit.Result.YES, counted from 0 in the file, that the scan still says
// none to: "<fixture>#<index>". Each was read in its rule's text, and each
// makes a YES for every subject, or for one action, under no
// group test. polkitd gives such a YES to the subject the check asks about as
// well, so the check's own questions see it; the scan's "none" speaks only of
// grants that depend on a group, which those questions can't see (a YES on a
// group's absence, a non-YES return under a group and then a YES). A new
// entry is a change of what the scan proves.
var oneTokenNone = map[string]bool{
	"debian-13/flatpak/org.freedesktop.Flatpak.rules#0":                       true, // NOT_HANDLED, line 12
	"debian-13/flatpak/org.freedesktop.Flatpak.rules#1":                       true, // AUTH_ADMIN, line 17
	"debian-13/flatpak/org.freedesktop.Flatpak.rules#2":                       true, // NOT_HANDLED, line 20
	"debian-13/gnome-remote-desktop/20-gnome-remote-desktop.rules#0":          true, // NOT_HANDLED, line 11
	"debian-13/malcontent/com.endlessm.ParentalControls.rules#0":              true, // NOT_HANDLED, line 34
	"fedora-44/fedora-third-party/org.fedoraproject.thirdparty.rules#0":       true, // NOT_HANDLED, line 10
	"fedora-44/flatpak/org.freedesktop.Flatpak.rules#0":                       true, // NOT_HANDLED, line 12
	"fedora-44/flatpak/org.freedesktop.Flatpak.rules#1":                       true, // AUTH_ADMIN, line 17
	"fedora-44/flatpak/org.freedesktop.Flatpak.rules#2":                       true, // NOT_HANDLED, line 20
	"fedora-44/gnome-remote-desktop/20-gnome-remote-desktop.rules#0":          true, // NOT_HANDLED, line 15
	"fedora-44/malcontent/com.endlessm.ParentalControls.rules#0":              true, // NOT_HANDLED, line 51
	"fedora-45/fedora-third-party/org.fedoraproject.thirdparty.rules#0":       true, // NOT_HANDLED, line 10
	"fedora-45/flatpak/org.freedesktop.Flatpak.rules#0":                       true, // NOT_HANDLED, line 12
	"fedora-45/flatpak/org.freedesktop.Flatpak.rules#1":                       true, // AUTH_ADMIN, line 17
	"fedora-45/flatpak/org.freedesktop.Flatpak.rules#2":                       true, // NOT_HANDLED, line 20
	"fedora-45/gnome-remote-desktop/20-gnome-remote-desktop.rules#0":          true, // NOT_HANDLED, line 20
	"fedora-45/malcontent/com.endlessm.ParentalControls.rules#0":              true, // NOT_HANDLED, line 51
	"ubuntu-24.04/flatpak/org.freedesktop.Flatpak.rules#0":                    true, // NOT_HANDLED, line 12
	"ubuntu-24.04/flatpak/org.freedesktop.Flatpak.rules#1":                    true, // AUTH_ADMIN, line 17
	"ubuntu-24.04/flatpak/org.freedesktop.Flatpak.rules#2":                    true, // NOT_HANDLED, line 20
	"ubuntu-24.04/gnome-remote-desktop/20-gnome-remote-desktop.rules#0":       true, // NOT_HANDLED, line 11
	"ubuntu-24.04/policykit-desktop-privileges/com.ubuntu.desktop.rules#0":    true, // NO, line 71
	"ubuntu-26.04/flatpak/org.freedesktop.Flatpak.rules#0":                    true, // NOT_HANDLED, line 12
	"ubuntu-26.04/flatpak/org.freedesktop.Flatpak.rules#1":                    true, // AUTH_ADMIN, line 17
	"ubuntu-26.04/flatpak/org.freedesktop.Flatpak.rules#2":                    true, // NOT_HANDLED, line 20
	"ubuntu-26.04/gnome-remote-desktop/20-gnome-remote-desktop.rules#0":       true, // NOT_HANDLED, line 15
	"ubuntu-26.04/libmalcontent-common/com.endlessm.ParentalControls.rules#0": true, // NOT_HANDLED, line 51
	"ubuntu-26.04/policykit-desktop-privileges/com.ubuntu.desktop.rules#0":    true, // NO, line 71
}

func TestStockOneChangedTokenIsNotClearWrongly(t *testing.T) {
	root := filepath.Join("testdata", "stock")
	var found []string
	n := 0
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || !strings.HasSuffix(p, ".rules") {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		idx := 0
		for _, loc := range polkitResult.FindAllSubmatchIndex(src, -1) {
			if string(src[loc[2]:loc[3]]) == "YES" {
				continue
			}
			i := idx
			idx++
			n++
			mut := append(append(append([]byte{}, src[:loc[0]]...), "polkit.Result.YES"...), src[loc[1]:]...)
			v, r := ScanFile(fi.Name(), mut)
			if e := listedEntry(src); e != nil {
				// a listed file with one change is no longer accepted by the list
				if strings.HasPrefix(string(r), listedPrefix) {
					t.Errorf("%s#%d: still accepted by the list: %s", rel, i, Describe(v, r))
				}
			}
			if v == None {
				found = append(found, fmt.Sprintf("%s#%d", rel, i))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 30 {
		t.Errorf("only %d changes tried", n)
	}
	for _, k := range found {
		if !oneTokenNone[k] {
			t.Errorf("%s: a changed token gives none, not in the table", k)
		}
	}
	for k := range oneTokenNone {
		if !slices.Contains(found, k) {
			t.Errorf("%s: in the table, but no longer none", k)
		}
	}
}

// skipQuoted returns the index after a string literal or a comment that
// starts at i, or i if none does.
func skipQuoted(s []byte, i int) int {
	switch {
	case s[i] == '"' || s[i] == '\'':
		for j := i + 1; j < len(s); j++ {
			if s[j] == '\\' {
				j++
			} else if s[j] == s[i] {
				return j + 1
			}
		}
		return len(s)
	case s[i] == '/' && i+1 < len(s) && s[i+1] == '/':
		for i < len(s) && s[i] != '\n' {
			i++
		}
		return i
	case s[i] == '/' && i+1 < len(s) && s[i+1] == '*':
		if j := strings.Index(string(s[i+2:]), "*/"); j >= 0 {
			return i + 2 + j + 2
		}
		return len(s)
	}
	return i
}

// matchClose returns the index of the bracket that closes the one at s[i].
func matchClose(s []byte, i int) int {
	open := s[i]
	cl := map[byte]byte{'(': ')', '{': '}'}[open]
	depth := 0
	for j := i; j < len(s); j++ {
		if k := skipQuoted(s, j); k != j {
			j = k - 1
			continue
		}
		switch s[j] {
		case open:
			depth++
		case cl:
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// underGroupTest says whether the text at pos is in the body of an "if"
// whose condition holds a group test (isInGroup).
func underGroupTest(s []byte, pos int) bool {
	ifRE := regexp.MustCompile(`\bif\s*\(`)
	for _, loc := range ifRE.FindAllIndex(s[:pos], -1) {
		open := loc[1] - 1
		end := matchClose(s, open)
		if end < 0 || end >= pos || !strings.Contains(string(s[open:end]), "isInGroup") {
			continue
		}
		k := end + 1
		for k < len(s) && (s[k] == ' ' || s[k] == '\n' || s[k] == '\t' || s[k] == '\r') {
			k++
		}
		if k < len(s) && s[k] == '{' {
			if c := matchClose(s, k); c >= pos {
				return true
			}
		} else if j := strings.IndexByte(string(s[k:]), ';'); j >= 0 && k+j >= pos {
			return true
		}
	}
	return false
}

// A group test negated, or a YES under a group test made NO or AUTH_ADMIN, one
// change at a time, in every stock fixture, is never none: the first is a
// negated group predicate (a grant on a group's absence, or one the scan can't
// tell), the others a non-YES return under a group.
func TestStockGroupChangesAreNeverNone(t *testing.T) {
	root := filepath.Join("testdata", "stock")
	isInGroup := regexp.MustCompile(`\b[A-Za-z_]+\.isInGroup\(`)
	yes := regexp.MustCompile(`polkit\.Result\.YES`)
	var neg, non int
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || !strings.HasSuffix(p, ".rules") {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		try := func(kind string, i int, loc []int, with string) {
			mut := append(append(append([]byte{}, src[:loc[0]]...), with...), src[loc[1]:]...)
			if v, r := ScanFile(fi.Name(), mut); v == None {
				t.Errorf("%s: %s #%d gives %s", filepath.ToSlash(rel), kind, i, Describe(v, r))
			}
		}
		for i, loc := range isInGroup.FindAllIndex(src, -1) {
			neg++
			try("negated group test", i, loc, "!"+string(src[loc[0]:loc[1]]))
		}
		i := 0
		for _, loc := range yes.FindAllIndex(src, -1) {
			if !underGroupTest(src, loc[0]) {
				continue
			}
			non++
			try("NO under a group", i, loc, "polkit.Result.NO")
			try("AUTH_ADMIN under a group", i, loc, "polkit.Result.AUTH_ADMIN")
			i++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d negated group tests, %d YES under a group tried", neg, non)
	if neg < 40 || non < 40 {
		t.Errorf("only %d negated group tests and %d YES under a group tried", neg, non)
	}
}
