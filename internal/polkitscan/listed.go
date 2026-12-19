package polkitscan

import (
	"crypto/sha256"
	"encoding/hex"
)

// ListedEntry is one stock rules file the scan accepts by the sha256 of its
// whole content, though the whitelist of strict.go can't read it (a variable
// local to the rule, a switch, a helper callback, a regular expression, a
// call of polkit.log or polkit.spawn).
//
// An entry is listed only if a reader went through the whole file and found
// that it:
//   - sets no global: no top-level var, let, const or function, no
//     assignment to a name it doesn't declare, so it can't replace the
//     Subject, Action or Details constructors the engine builds each call
//     from, nor polkit;
//   - touches no prototype, no Object.* mutator, no property of polkit or of
//     polkit.Result;
//   - uses its second parameter only as .user, .local, .active, .system_unit
//     or .no_new_privileges, and never passes, stores or logs it;
//   - for the pkla glue: hands only the user's name, and "local" and "active",
//     to a program that looks groups up by that name in the group database
//     (polkit-pkla-compat's pkla-check-authorization takes them from
//     getgrouplist on the user name), never the caller's held groups.
//
// The answer for such a file is None for ScanFile, and for ScanRules when
// every other file of the folders is clear or listed too: a listed file is
// sound only beside files that can't change what it relies on, and the
// whitelist can't write a global or touch a prototype.
type ListedEntry struct {
	Name    string // the name in the reason: "polkitscan:listed:<Name>"
	Package string
	Version string
	Path    string // where the package puts the file
	SHA256  string // of the whole file, lowercase hex
}

// Listed is the table. testdata/stock holds each file; the tests read them.
var Listed = []ListedEntry{
	{"fedora-45/plasma-setup", "plasma-setup", "6.8.4-2.fc45", "/usr/share/polkit-1/rules.d/plasma-setup-polkit.rules", "04576635bb9f04c663b72170797a8ebe145acb1f08222b0d5f0443ed82e216a6"},
	{"fedora-45/upower", "upower", "1.91.6-1.fc45", "/usr/share/polkit-1/rules.d/org.freedesktop.upower.rules", "d0462339afb91caaa9585bf275763fd00e868b52932b4a7d4561c34ea7156515"},
	{"fedora-45/polkit-pkla-compat", "polkit-pkla-compat", "0.1-33.fc45", "/etc/polkit-1/rules.d/49-polkit-pkla-compat.rules", "43fb533d3b2c548fd43b4f14b9d1f1a76a33db16d6e88299e1aab21859ec7f7d"},
	{"fedora-45/cosmic-initial-setup", "cosmic-initial-setup", "1.12.0-2.fc45", "/usr/share/polkit-1/rules.d/20-cosmic-initial-setup.rules", "df39cb1a3fd4dd559c7236b5c8b0206dc2d014a64043df6d870060b42f267e61"},
	{"ubuntu-24.04/arctica-greeter", "arctica-greeter", "0.99.5.0-3ubuntu2", "/usr/share/polkit-1/rules.d/50-org.Arctica-Project.arctica-greeter.rules", "5d740c23d0f2376355b7f9457ca9b803f77fa25e34d4d5235cb55e6058ba248f"},
	{"ubuntu-24.04/unity-greeter", "unity-greeter", "24.04.1-0ubuntu1", "/usr/share/polkit-1/rules.d/01-unity-greeter.rules", "c2f31790da082bd2afc09206a0785ac92fa18437b59476909828fa9c9f9f9a7b"},
	{"ubuntu-24.04/gnome-initial-setup", "gnome-initial-setup", "46.3-1ubuntu3~24.04.2", "/usr/share/polkit-1/rules.d/20-gnome-initial-setup.rules", "e8d930c2f4ef56727ab4e64ebe21c98e3ab7aaf3a4079d15ddc6acf324a5a412"},
	{"ubuntu-24.04/polkitd-pkla", "polkitd-pkla", "124-2ubuntu1.24.04.4", "/usr/share/polkit-1/rules.d/49-polkit-pkla-compat.rules", "774575a41c374979902e4d775db9b4eae8f34cd65df690cca490f13a68a544c1"},
}

const listedPrefix = "polkitscan:listed:"

// ListedReason is the reason of a listed file: polkitscan:listed:<Name>.
func ListedReason(e *ListedEntry) Reason { return Reason(listedPrefix + e.Name) }

func listedEntry(src []byte) *ListedEntry {
	h := listedHashOf(src)
	for i := range Listed {
		if Listed[i].SHA256 == h {
			return &Listed[i]
		}
	}
	return nil
}

func listedHashOf(src []byte) string {
	sum := sha256.Sum256(src)
	return hex.EncodeToString(sum[:])
}
