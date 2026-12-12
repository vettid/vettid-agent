// Package runfolders is the run folders of the separate-account mode on
// Windows (AGENT-SEPARATE-ACCOUNT §2 step 5, §3 "Files a run creates",
// AGENT-PLAN A3.10c): the folders the service makes for each run in a
// slot, their access lists, the grants to the run's logon SID at the
// points §2 names, key/ for the runner-owned key file, and their removal,
// which never follows a link.
//
// This file holds the lists, as SDDL; it is platform-free so the lists
// can be read and tested anywhere.
package runfolders

import (
	"fmt"
	"strings"
)

// The access masks named by the lists below.
const (
	// RunFolderSelf is the logon SID's entry on a run folder itself:
	// list, add file, add subfolder, read and traverse, without DELETE,
	// so the program cannot rename a run folder out of cleanup's reach.
	RunFolderSelf = 0x1200af
	// RunFolderInside is the logon SID's inherit-only entry for what is
	// inside a run folder: Modify, without WRITE_DAC or WRITE_OWNER.
	RunFolderInside = 0x1301bf
	// OwnerRightsInside is the inherit-only OWNER RIGHTS entry:
	// READ_CONTROL and SYNCHRONIZE.
	OwnerRightsInside = 0x120000
	// ReadExecute is FILE_GENERIC_READ and FILE_GENERIC_EXECUTE: the
	// logon SID's entry on work/in/.
	ReadExecute = 0x1200a9
	// KeyFolderSelf is the logon SID's entry on key/ itself:
	// FILE_ADD_FILE, FILE_TRAVERSE and SYNCHRONIZE, inherited by nothing.
	KeyFolderSelf = 0x100022
)

// baseEntries are SYSTEM, Administrators and the service, full control,
// inherited by files and subfolders.
func baseEntries(service string) string {
	return fmt.Sprintf("(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%s)", service)
}

// PrivateList is a store's list that not even Administrators reach
// directly: SYSTEM and the service, full control, inherited by files and
// subfolders, protected (the runner passwords' folder; chosen).
func PrivateList(service string) string {
	return fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;%s)", service)
}

// BaseList is every run folder's list before step 5, and after the
// run's grants are revoked: the service's own, protected.
func BaseList(service string) string {
	return "D:P" + baseEntries(service)
}

// RunList is a run folder's list from step 5 (the owner's choice wbl):
// the base, the logon SID's entry on the folder itself and its
// inherit-only Modify, the inherit-only OWNER RIGHTS entry, and the
// inherit-only WRITE_DAC for that run's logon SID only.
func RunList(service, logon string) string {
	return fmt.Sprintf("D:P%s(A;;%#x;;;%s)(A;OICIIO;%#x;;;%s)(A;OICIIO;%#x;;;OW)(A;OICIIO;WD;;;%s)",
		baseEntries(service), RunFolderSelf, logon, RunFolderInside, logon, OwnerRightsInside, logon)
}

// InList is work/in/'s list from step 5: the base and the logon SID's
// read and execute, inherited by files and subfolders.
func InList(service, logon string) string {
	return fmt.Sprintf("D:P%s(A;OICI;%#x;;;%s)", baseEntries(service), ReadExecute, logon)
}

// SecretGranted is secret/'s list from the secret's grant, the last step
// before the program's resume: the base and the logon SID's read,
// inherited by its file. Before it secret/ has BaseList.
func SecretGranted(service, logon string) string {
	return fmt.Sprintf("D:P%s(A;OICI;FR;;;%s)", baseEntries(service), logon)
}

// KeyList is key/'s list from step 5 until the key/ entry removal: the
// base and the logon SID's KeyFolderSelf on the folder itself. After
// the removal key/ has BaseList.
func KeyList(service, logon string) string {
	return fmt.Sprintf("D:P%s(A;;%#x;;;%s)", baseEntries(service), KeyFolderSelf, logon)
}

// inherited is what a file (dir false) or a subfolder (dir true) made
// inside a folder with the SDDL list parent gets from it, as SDDL: the
// parent's entries that a file or a folder inherits, marked inherited.
// It is used to check what is already inside work/in/ and secret/; only
// the forms the lists above use are known.
func inherited(parent string, dir bool) (string, error) {
	rest, ok := strings.CutPrefix(parent, "D:P(")
	if !ok || !strings.HasSuffix(rest, ")") {
		return "", fmt.Errorf("not a protected list: %s", parent)
	}
	out := "D:"
	for _, ace := range strings.Split(strings.TrimSuffix(rest, ")"), ")(") {
		f := strings.Split(ace, ";")
		if len(f) != 6 || f[0] != "A" {
			return "", fmt.Errorf("unknown entry %q", ace)
		}
		switch f[1] {
		case "":
			continue // the folder itself only
		case "OICI", "OICIIO":
			if dir {
				f[1] = "OICIID"
			} else {
				f[1] = "ID"
			}
			out += "(" + strings.Join(f, ";") + ")"
		default:
			return "", fmt.Errorf("unknown flags %q", f[1])
		}
	}
	return out, nil
}
