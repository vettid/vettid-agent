package polkitscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The stock rules.d files of Ubuntu 24.04 and Fedora 45 (testdata/stock/SOURCE.md),
// and what the whitelist alone says of the ones it can't read.
var stockStrict = map[string]Reason{
	"debian-13/gdm3/20-gdm.rules":                                               ReasonParse,
	"fedora-44/gnome-initial-setup/20-gnome-initial-setup.rules":                ReasonParse,
	"fedora-44/gdm/20-gdm.rules":                                                ReasonRegex,
	"fedora-44/polkit-pkla-compat/49-polkit-pkla-compat.rules":                  ReasonRegex,
	"fedora-45/gdm/20-gdm.rules":                                                ReasonRegex,
	"fedora-45/gnome-initial-setup/20-gnome-initial-setup.rules":                ReasonParse,
	"fedora-45/plasma-setup/plasma-setup-polkit.rules":                          ReasonAlias,
	"fedora-45/polkit-pkla-compat/49-polkit-pkla-compat.rules":                  ReasonRegex,
	"fedora-45/upower/org.freedesktop.upower.rules":                             ReasonAlias,
	"ubuntu-24.04/arctica-greeter/50-org.Arctica-Project.arctica-greeter.rules": ReasonUnknownCall,
	"ubuntu-24.04/gnome-initial-setup/20-gnome-initial-setup.rules":             ReasonParse,
	"ubuntu-24.04/polkitd-pkla/49-polkit-pkla-compat.rules":                     ReasonRegex,
	"ubuntu-24.04/unity-greeter/01-unity-greeter.rules":                         ReasonParse,
	"ubuntu-26.04/gdm3/20-gdm.rules":                                            ReasonRegex,
	"ubuntu-26.04/gnome-initial-setup/20-gnome-initial-setup.rules":             ReasonParse,
}

// A file whose bytes are those of another fixture's listed entry (the same
// package text on another release) is accepted under that entry's name.
var stockListedAs = map[string]string{
	"fedora-44/gdm/20-gdm.rules":                               "fedora-45/gdm",
	"fedora-44/polkit-pkla-compat/49-polkit-pkla-compat.rules": "fedora-45/polkit-pkla-compat",
	"ubuntu-26.04/gdm3/20-gdm.rules":                           "fedora-45/gdm",
}

// The files listed for reaching the process only: the group scan reads them
// as if unlisted, so they are undecided with the list too.
var stockNotListed = map[string]bool{
	"fedora-44/gnome-initial-setup/20-gnome-initial-setup.rules":    true,
	"fedora-45/gnome-initial-setup/20-gnome-initial-setup.rules":    true,
	"ubuntu-26.04/gnome-initial-setup/20-gnome-initial-setup.rules": true,
}

// Fedora's firewalld ships the rules of a desktop as a ".choice" file and its
// %posttrans scriptlet links org.fedoraproject.FirewallD1.rules to it, in the
// same folder, by a plain relative name, on workstation, silverblue, kde and
// kinoite (testdata/stock/SOURCE.md). The link's name is what polkit loads.
const (
	firewalldLink   = "org.fedoraproject.FirewallD1.rules"
	firewalldChoice = "org.fedoraproject.FirewallD1.desktop.rules.choice"
)

func stockText(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "stock", rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func withoutList(t *testing.T, f func()) {
	t.Helper()
	saved := Listed
	Listed = nil
	defer func() { Listed = saved }()
	f()
}

func TestStockFiles(t *testing.T) {
	n := 0
	err := filepath.Walk(filepath.Join("testdata", "stock"), func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || !strings.HasSuffix(p, ".rules") {
			return err
		}
		n++
		rel, _ := filepath.Rel(filepath.Join("testdata", "stock"), p)
		rel = filepath.ToSlash(rel)
		b := stockText(t, rel)
		want, hard := stockStrict[rel]
		withoutList(t, func() {
			sv, sr := ScanFile(fi.Name(), b)
			switch {
			case hard && (sv != Undecided || sr != want):
				t.Errorf("%s by the whitelist: %s, want undecided (%s)", rel, Describe(sv, sr), want)
			case !hard && (sv != None || sr != ReasonClear):
				t.Errorf("%s by the whitelist: %s, want none", rel, Describe(sv, sr))
			}
		})
		lv, lr := ScanFile(fi.Name(), b)
		switch {
		case stockNotListed[rel]:
			if lv != Undecided || lr != stockStrict[rel] {
				t.Errorf("%s: %s", rel, Describe(lv, lr))
			}
		case hard:
			name := filepath.ToSlash(filepath.Dir(rel))
			if as, ok := stockListedAs[rel]; ok {
				name = as
			}
			if lv != None || !strings.HasPrefix(string(lr), listedPrefix+name) {
				t.Errorf("%s with the list: %s", rel, Describe(lv, lr))
			}
		default:
			if lv != None || lr != ReasonClear {
				t.Errorf("%s with the list: %s", rel, Describe(lv, lr))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 40 {
		t.Errorf("only %d stock files", n)
	}
}

// Every entry of the table is a file of testdata, by its hash, at its path's
// name; and every file the whitelist can't read, but for two, is listed.
func TestListedTable(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range Listed {
		dir, pkg, _ := strings.Cut(e.Name, "/")
		_ = dir
		matches, _ := filepath.Glob(filepath.Join("testdata", "stock", dir, pkg, filepath.Base(e.Path)))
		if len(matches) != 1 {
			t.Errorf("%s: no fixture", e.Name)
			continue
		}
		b, _ := os.ReadFile(matches[0])
		if got := listedEntry(b); got == nil || got.Name != e.Name {
			t.Errorf("%s: the fixture is not on the list under this name", e.Name)
		}
		if seen[e.SHA256] || seen[e.Name] {
			t.Errorf("%s: twice", e.Name)
		}
		seen[e.SHA256], seen[e.Name] = true, true
		if !strings.HasPrefix(e.Path, "/usr/share/polkit-1/rules.d/") && !strings.HasPrefix(e.Path, "/etc/polkit-1/rules.d/") {
			t.Errorf("%s: path %s", e.Name, e.Path)
		}
		if len(e.SHA256) != 64 || e.Package == "" || e.Version == "" {
			t.Errorf("%s: incomplete", e.Name)
		}
	}
	if len(Listed) != 12 {
		t.Errorf("%d entries", len(Listed))
	}
	// the three initial-setup texts of GNOME 50 and 51 return auth_admin
	// under a group: for reaching the process only; the others for both
	for _, e := range Listed {
		reachOnly := strings.HasSuffix(e.Name, "gnome-initial-setup") && !strings.HasPrefix(e.Name, "ubuntu-24.04")
		if !e.Vouches(PropReach) || e.Vouches(PropAbsence) == reachOnly {
			t.Errorf("%s: properties %d", e.Name, e.Props)
		}
	}
	// one changed byte is no longer listed
	b := stockText(t, "fedora-45/upower/org.freedesktop.upower.rules")
	if v, _ := ScanFile("x.rules", append(append([]byte{}, b...), ' ')); v != Undecided {
		t.Errorf("an edited listed file: %s", v)
	}
}

// The desktop sets (the packages a stock install of each pulls in, as SOURCE.md
// says): the verdict of the union, in /usr/share/polkit-1/rules.d, by the
// whitelist alone, and with the list.
func TestStockDesktopSets(t *testing.T) {
	sets := []struct {
		name, dist string
		pkgs       []string
		strict     Verdict
		listed     Verdict
	}{
		{"Kubuntu 24.04", "ubuntu-24.04",
			[]string{"bolt", "fwupd", "geoclue-2.0", "network-manager", "packagekit", "policykit-desktop-privileges", "polkitd", "systemd"}, None, None},
		{"Ubuntu 24.04 desktop", "ubuntu-24.04",
			[]string{"bolt", "brltty", "fwupd", "gamemode-daemon", "geoclue-2.0", "gnome-control-center-data", "gnome-initial-setup", "gnome-remote-desktop",
				"gvfs-backends", "network-manager", "packagekit", "policykit-desktop-privileges", "polkitd", "sssd-common", "systemd"}, Undecided, None},
		{"Fedora 45 KDE", "fedora-45",
			[]string{"bolt", "brltty", "fedora-third-party", "firewalld", "flatpak", "fwupd", "geoclue2", "kde-settings", "NetworkManager", "PackageKit", "plasma-setup",
				"polkit", "polkit-pkla-compat", "sssd-common", "systemd", "systemd-networkd", "upower"}, Undecided, None},
		{"Fedora 45 Workstation", "fedora-45",
			[]string{"bolt", "brltty", "dnf5daemon-server-polkit", "fedora-third-party", "firewalld", "flatpak", "fwupd", "gamemode", "gdm", "geoclue2", "gnome-control-center",
				"gnome-initial-setup", "gnome-remote-desktop", "gvfs", "libvirt-daemon-common", "malcontent", "NetworkManager", "PackageKit", "polkit",
				"polkit-pkla-compat", "sssd-common", "systemd", "systemd-networkd", "upower"}, Undecided, Undecided},
	}
	for _, s := range sets {
		m := newMem()
		for _, pkg := range s.pkgs {
			if pkg == "firewalld" {
				// installed as the package's scriptlet leaves it: the name
				// org.fedoraproject.FirewallD1.rules is a link to the .choice file
				m.put(usr, firewalldLink, string(stockText(t, s.dist+"/firewalld/"+firewalldChoice)))
				continue
			}
			files, err := filepath.Glob(filepath.Join("testdata", "stock", s.dist, pkg, "*.rules"))
			if err != nil || len(files) == 0 {
				t.Fatalf("%s: no files for %s", s.name, pkg)
			}
			for _, f := range files {
				b, _ := os.ReadFile(f)
				m.put(usr, filepath.Base(f), string(b))
			}
		}
		dirs := DefaultDirs("")
		withoutList(t, func() {
			if v, r := ScanRules(m, dirs); v != s.strict {
				t.Errorf("%s by the whitelist: %s", s.name, Describe(v, r))
			}
		})
		v, r := ScanRules(m, dirs)
		if v != s.listed {
			t.Errorf("%s with the list: %s", s.name, Describe(v, r))
		}
		if v == None && !strings.HasPrefix(string(r), listedPrefix) && s.strict == Undecided {
			t.Errorf("%s: the reason %s should name a list entry", s.name, r)
		}
		if v == None && s.strict == None && r != ReasonClear {
			t.Errorf("%s: the reason %s should be clear", s.name, r)
		}
	}
}

// The rules of the firewalld link, judged under the link's name, are a
// presence grant: clear by the whitelist alone.
func TestFirewalldChoice(t *testing.T) {
	b := stockText(t, "fedora-45/firewalld/"+firewalldChoice)
	withoutList(t, func() {
		if v, r := ScanFile(firewalldLink, b); v != None || r != ReasonClear {
			t.Errorf("%s", Describe(v, r))
		}
	})
	// and not loaded under its own name: it doesn't end in ".rules"
	if v, r := ScanFile(firewalldChoice, b); v != None || r != ReasonNotLoaded {
		t.Errorf("%s", Describe(v, r))
	}
}
