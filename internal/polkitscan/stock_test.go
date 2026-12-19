package polkitscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The stock rules.d files of Ubuntu 24.04 and Fedora 45, as testdata/stock/SOURCE.md
// says, and the verdict of each: strict, and extended.
var stockFiles = map[string][2]Reason{
	"fedora-45/gdm/20-gdm.rules":                                    {ReasonRegex, ReasonRegex},
	"fedora-45/gnome-initial-setup/20-gnome-initial-setup.rules":    {ReasonParse, ReasonParse},
	"fedora-45/plasma-setup/plasma-setup-polkit.rules":              {ReasonAlias, ReasonNoParams},
	"fedora-45/polkit-pkla-compat/49-polkit-pkla-compat.rules":      {ReasonRegex, ReasonNoParams},
	"fedora-45/upower/org.freedesktop.upower.rules":                 {ReasonAlias, ReasonNoParams},
	"ubuntu-24.04/gnome-initial-setup/20-gnome-initial-setup.rules": {ReasonParse, ReasonNoParams},
}

func stockText(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "stock", rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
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
		sv, sr := ScanFile(fi.Name(), b)
		ev, er := ScanFileExtended(fi.Name(), b)
		want, listed := stockFiles[rel]
		if !listed {
			want = [2]Reason{ReasonClear, ReasonClear}
		}
		if listed {
			if sv != Undecided || sr != want[0] {
				t.Errorf("%s strict: %s, want undecided (%s)", rel, Describe(sv, sr), want[0])
			}
			if want[1] == ReasonNoParams && (ev != None || er != ReasonNoParams) || want[1] != ReasonNoParams && (ev != Undecided || er != want[1]) {
				t.Errorf("%s extended: %s, want %s", rel, Describe(ev, er), want[1])
			}
		} else if sv != None || ev != None {
			t.Errorf("%s: strict %s, extended %s, want none", rel, Describe(sv, sr), Describe(ev, er))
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

// The desktop sets (the packages a stock install of each pulls in, as SOURCE.md
// says): the verdict of the union, in /usr/share/polkit-1/rules.d.
func TestStockDesktopSets(t *testing.T) {
	sets := []struct {
		name, dist string
		pkgs       []string
		strict     Verdict
		extended   Verdict
	}{
		{"Kubuntu 24.04", "ubuntu-24.04",
			[]string{"bolt", "fwupd", "geoclue-2.0", "network-manager", "packagekit", "policykit-desktop-privileges", "polkitd", "systemd"}, None, None},
		{"Ubuntu 24.04 desktop", "ubuntu-24.04",
			[]string{"bolt", "brltty", "fwupd", "gamemode-daemon", "geoclue-2.0", "gnome-control-center-data", "gnome-initial-setup", "gnome-remote-desktop",
				"gvfs-backends", "network-manager", "packagekit", "policykit-desktop-privileges", "polkitd", "sssd-common", "systemd"}, Undecided, None},
		{"Fedora 45 KDE", "fedora-45",
			[]string{"bolt", "brltty", "fedora-third-party", "flatpak", "fwupd", "geoclue2", "kde-settings", "NetworkManager", "PackageKit", "plasma-setup",
				"polkit", "polkit-pkla-compat", "sssd-common", "systemd", "systemd-networkd", "upower"}, Undecided, None},
		{"Fedora 45 Workstation", "fedora-45",
			[]string{"bolt", "brltty", "dnf5daemon-server-polkit", "fedora-third-party", "flatpak", "fwupd", "gamemode", "gdm", "geoclue2", "gnome-control-center",
				"gnome-initial-setup", "gnome-remote-desktop", "gvfs", "libvirt-daemon-common", "malcontent", "NetworkManager", "PackageKit", "polkit",
				"polkit-pkla-compat", "sssd-common", "systemd", "systemd-networkd", "upower"}, Undecided, Undecided},
	}
	for _, s := range sets {
		m := newMem()
		for _, pkg := range s.pkgs {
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
		if v, r := ScanRules(m, dirs); v != s.strict {
			t.Errorf("%s strict: %s", s.name, Describe(v, r))
		}
		if v, r := ScanRulesExtended(m, dirs); v != s.extended {
			t.Errorf("%s extended: %s", s.name, Describe(v, r))
		}
	}
}
