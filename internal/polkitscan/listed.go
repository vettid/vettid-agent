package polkitscan

import (
	"crypto/sha256"
	"encoding/hex"
)

// Property is what a listing vouches for. An entry is listed for each
// property it was read for, with its argument (AGENT-LINUX-RUNTIME §11.4,
// "What a listing vouches for"):
//
//   - PropReach: no rule of the file can reach the process: the file sets no
//     global (no top-level var, let, const or function, no assignment to a
//     name it doesn't declare, so it can't replace the Subject, Action or
//     Details constructors the engine builds each call from, nor polkit);
//     touches no prototype, no Object.* mutator, no property of polkit or of
//     polkit.Result; uses its second parameter only as .user, .local,
//     .active, .system_unit, .no_new_privileges, .isInGroup or .isInNetGroup
//     (the grammar's own reach parse allows .system_unit only as a grant that
//     a missing field can only take away, and .no_new_privileges not at all;
//     a listed file that uses them otherwise was read for what a missing
//     field does there),
//     and never passes, stores, prints or loops over it, and never reads
//     .pid, .uid, .seat or .session; keeps nothing between calls and reads no
//     clock or chance; and a polkit.spawn is handed only the user's name,
//     "local", "active" and the action (the pkla helper), nothing of the
//     process.
//   - PropAbsence: fewer groups can't gain anything: no grant on a group's
//     absence (YES under a negated group test), and nothing under a group
//     test, other than YES, that could hide a later grant.
//
// A file read for the first only does not switch off the second: the group
// scan reads it as it would unlisted.
type Property uint8

const (
	PropReach Property = 1 << iota
	PropAbsence
	// PropBoth is an entry read for both.
	PropBoth = PropReach | PropAbsence
)

// ListedEntry is one stock rules file the scan accepts by the sha256 of its
// whole content, though the whitelist of strict.go can't read it (a variable
// local to the rule, a switch, a helper callback, a regular expression, a
// call of polkit.log or polkit.spawn).
//
// An entry is listed only if a reader went through the whole file and found
// that it meets the criterion of each property it is listed for (Property),
// and, for both, that it sets no global and touches no prototype: a listed
// file is sound only beside files that can't change what it relies on, and
// the whitelist can't write a global or touch a prototype.
//
// The group scan (ScanFile, ScanRules) answers None for such a file only
// for an entry listed for group absence, and the answer for reaching the
// process (ReachFile) passes it only if listed for that.
type ListedEntry struct {
	Name    string // the name in the reason: "polkitscan:listed:<Name>"
	Package string
	Version string
	Path    string // where the package puts the file
	SHA256  string // of the whole file, lowercase hex
	Props   Property
}

// Vouches says whether the entry was read for the property.
func (e *ListedEntry) Vouches(p Property) bool { return e.Props&p == p }

// Listed is the table. testdata/stock holds each file; the tests read them.
var Listed = []ListedEntry{
	{"fedora-45/plasma-setup", "plasma-setup", "6.8.4-2.fc45", "/usr/share/polkit-1/rules.d/plasma-setup-polkit.rules", "04576635bb9f04c663b72170797a8ebe145acb1f08222b0d5f0443ed82e216a6", PropBoth},
	{"fedora-45/upower", "upower", "1.91.6-1.fc45", "/usr/share/polkit-1/rules.d/org.freedesktop.upower.rules", "d0462339afb91caaa9585bf275763fd00e868b52932b4a7d4561c34ea7156515", PropBoth},
	{"fedora-45/polkit-pkla-compat", "polkit-pkla-compat", "0.1-33.fc45", "/etc/polkit-1/rules.d/49-polkit-pkla-compat.rules", "43fb533d3b2c548fd43b4f14b9d1f1a76a33db16d6e88299e1aab21859ec7f7d", PropBoth},
	{"ubuntu-24.04/arctica-greeter", "arctica-greeter", "0.99.5.0-3ubuntu2", "/usr/share/polkit-1/rules.d/50-org.Arctica-Project.arctica-greeter.rules", "5d740c23d0f2376355b7f9457ca9b803f77fa25e34d4d5235cb55e6058ba248f", PropBoth},
	{"ubuntu-24.04/unity-greeter", "unity-greeter", "24.04.1-0ubuntu1", "/usr/share/polkit-1/rules.d/01-unity-greeter.rules", "c2f31790da082bd2afc09206a0785ac92fa18437b59476909828fa9c9f9f9a7b", PropBoth},
	{"ubuntu-24.04/gnome-initial-setup", "gnome-initial-setup", "46.3-1ubuntu3~24.04.2", "/usr/share/polkit-1/rules.d/20-gnome-initial-setup.rules", "e8d930c2f4ef56727ab4e64ebe21c98e3ab7aaf3a4079d15ddc6acf324a5a412", PropBoth},
	{"ubuntu-24.04/polkitd-pkla", "polkitd-pkla", "124-2ubuntu1.24.04.4", "/usr/share/polkit-1/rules.d/49-polkit-pkla-compat.rules", "774575a41c374979902e4d775db9b4eae8f34cd65df690cca490f13a68a544c1", PropBoth},
	// gives nothing without the "gdm" group, and only YES or nothing under it
	{"fedora-45/gdm", "gdm", "51.2-1.fc45", "/usr/share/polkit-1/rules.d/20-gdm.rules", "134e91ed394511cda9e7aec31d95922cb4cd268314688ecd06fe4c11b1e9ae62", PropBoth},
	// no group test
	{"debian-13/gdm3", "gdm3", "48.0-2", "/usr/share/polkit-1/rules.d/20-gdm.rules", "4b5c4ab810923eacab94cefd3bf91661a3ea656e13be9abdc71fc18cdf14fcf9", PropBoth},
	// the three of gnome-initial-setup under a group test return auth_admin
	// there: read for reaching the process only
	{"ubuntu-26.04/gnome-initial-setup", "gnome-initial-setup", "50.0-0ubuntu7.1", "/usr/share/polkit-1/rules.d/20-gnome-initial-setup.rules", "23c736505b58fa915009a4bb6fe2b80bd72116b16d90e1993326564edf14a78d", PropReach},
	{"fedora-44/gnome-initial-setup", "gnome-initial-setup", "50.1-1.fc44", "/usr/share/polkit-1/rules.d/20-gnome-initial-setup.rules", "6241e147d107fbc2f786b7149c26abb75185cf9db5d921401e310f78f4e8bced", PropReach},
	{"fedora-45/gnome-initial-setup", "gnome-initial-setup", "51.1-1.fc45", "/usr/share/polkit-1/rules.d/20-gnome-initial-setup.rules", "97fe618c0987ec5fa08367a9ad934e86cd173be4ef05c4f4f7edebe6df566465", PropReach},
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
