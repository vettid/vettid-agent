//go:build windows

package runfolders

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/launcher"
)

// StatRight is the one right a slot's runner holds on the folders above
// its run folders while git transfers are on: FILE_READ_ATTRIBUTES, on
// the folder itself, inherited by nothing. Before it writes, git checks
// every folder of a path from the drive's root (it reads each one's
// attributes and makes any it can't read); without this right it can
// read neither runs nor runs\<n> and makes nothing. It lists nothing,
// traverses nothing and reads nothing inside (AGENT-PLAN §4.9).
const StatRight = 0x80

// statEntry is a runner's stat entry: an allow entry of StatRight for
// sid, with no inheritance.
func statEntry(sid string) string { return fmt.Sprintf("(A;;%#x;;;%s)", StatRight, sid) }

// SlotList is a slot folder's list: BaseList, and, with runner (its
// runner's SID), the runner's stat entry.
func SlotList(service, runner string) string {
	if runner == "" {
		return BaseList(service)
	}
	return BaseList(service) + statEntry(runner)
}

// statPrefix is a stat entry in normal form up to its SID.
var statPrefix = func() string {
	n, err := launcher.NormalList("D:" + statEntry("S-1-5-21-1-2-3-1001"))
	if err != nil {
		panic(err)
	}
	return strings.TrimSuffix(strings.TrimPrefix(n, "D:"), "S-1-5-21-1-2-3-1001)")
}()

// RunnerSID says whether s can be a runner's SID: a local account's.
func RunnerSID(s string) bool {
	return launcher.ValidSID(s) && strings.HasPrefix(s, "S-1-5-21-")
}

// splitList splits a list in normal form into its head ("D:" with its
// flags) and its entries.
func splitList(l string) (string, []string, error) {
	i := strings.IndexByte(l, '(')
	if i < 0 {
		return l, nil, nil
	}
	head, body := l[:i], l[i:]
	if !strings.HasSuffix(body, ")") {
		return "", nil, fmt.Errorf("the list %s could not be read", l)
	}
	aces := strings.Split(body[1:len(body)-1], ")(")
	for i, a := range aces {
		if strings.ContainsAny(a, "()") {
			return "", nil, fmt.Errorf("the list %s has an entry that could not be read", l)
		}
		aces[i] = "(" + a + ")"
	}
	return head, aces, nil
}

// statSID is the SID of a stat entry, or "" if ace is none.
func statSID(ace string) string {
	sid, ok := strings.CutPrefix(ace, statPrefix)
	if !ok {
		return ""
	}
	sid = strings.TrimSuffix(sid, ")")
	if !RunnerSID(sid) {
		return ""
	}
	return sid
}

// dropStat is aces without their stat entries, and those entries' SIDs.
func dropStat(aces []string) (rest, sids []string) {
	for _, a := range aces {
		if s := statSID(a); s != "" {
			sids = append(sids, s)
			continue
		}
		rest = append(rest, a)
	}
	return rest, sids
}

// setSlotList gives the slot folder h exactly SlotList(service, runner):
// a list already so is left as it is; BaseList with at most one stat
// entry (of an earlier runner, or of this one while transfers were on)
// is set; any other list is refused, as OpenSlot refuses it.
func setSlotList(h windows.Handle, service, runner string) error {
	want, err := launcher.NormalList(SlotList(service, runner))
	if err != nil {
		return err
	}
	got, err := readList(h)
	if err != nil {
		return err
	}
	if launcher.SameList(got, want) {
		return nil
	}
	base, err := launcher.NormalList(BaseList(service))
	if err != nil {
		return err
	}
	head, aces, err := splitList(got)
	if err != nil {
		return err
	}
	rest, sids := dropStat(aces)
	if len(sids) > 1 || head+strings.Join(rest, "") != base {
		return fmt.Errorf("the list reads back as %s", got)
	}
	w, err := ntCreate(h, "", windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening it to set its list: %w", err)
	}
	defer windows.CloseHandle(w)
	return setList(w, SlotList(service, runner))
}

// OpenSlotFor is OpenSlot for a slot whose runner, runner (its SID, a
// local account's), holds a stat entry on the slot's folder; with
// runner "" the folder has exactly BaseList (a stat entry left from an
// earlier start is removed), as OpenSlot gives it.
func OpenSlotFor(path, service, runner string) (*Slot, error) {
	if !launcher.ValidSID(service) {
		return nil, fmt.Errorf("the service SID %q is not a SID", service)
	}
	if runner != "" && !RunnerSID(runner) {
		return nil, fmt.Errorf("the runner SID %q is not a local account's", runner)
	}
	if !cleanDrivePath(path) {
		return nil, fmt.Errorf("the slot's folder %q is not a clean absolute path on a drive", path)
	}
	sd, err := createSD(service, BaseList(service))
	if err != nil {
		return nil, err
	}
	h, err := ntCreate(0, `\??\`+path, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF, windows.FILE_DIRECTORY_FILE, sd)
	if err != nil {
		return nil, fmt.Errorf("opening the slot's folder: %w", err)
	}
	if err := isFolder(h); err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("the slot's folder: %w", err)
	}
	if err := checkOwner(h, service); err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("the slot's folder: %w", err)
	}
	if err := setSlotList(h, service, runner); err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("the slot's folder: %w", err)
	}
	return &Slot{path: path, root: h, service: service}, nil
}

// MakeRunsFolder makes the slots' folder at path (runs, in the service's
// state folder) if it is missing, owned by service, its list inherited
// from the state folder as before (the folder made is given no list of
// its own), through a no-follow open; a folder already there is left as
// it is. SetRunsEntries checks it.
func MakeRunsFolder(path, service string) error {
	if !launcher.ValidSID(service) {
		return fmt.Errorf("the service SID %q is not a SID", service)
	}
	if !cleanDrivePath(path) {
		return fmt.Errorf("the slots' folder %q is not a clean absolute path on a drive", path)
	}
	sd, err := createSD(service, "")
	if err != nil {
		return err
	}
	h, err := ntCreate(0, `\??\`+path, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF, windows.FILE_DIRECTORY_FILE, sd)
	if err != nil {
		return fmt.Errorf("making the slots' folder: %w", err)
	}
	return windows.CloseHandle(h)
}

// SetRunsEntries gives the slots' folder at path (runs, which the
// service makes in its state folder and which inherits that folder's
// list) exactly one stat entry for each SID of runners, and keeps the
// entries it inherits; with none it has only its inherited entries, as
// the service makes it. It must be a folder, not a link, owned by
// service; an entry of its own that is not a stat entry is refused. It
// is set through a no-follow handle and read back.
func SetRunsEntries(path, service string, runners []string) error {
	if !launcher.ValidSID(service) {
		return fmt.Errorf("the service SID %q is not a SID", service)
	}
	seen := map[string]bool{}
	for _, r := range runners {
		if !RunnerSID(r) || seen[r] {
			return fmt.Errorf("the runner SID %q is not a local account's, or is named twice", r)
		}
		seen[r] = true
	}
	if !cleanDrivePath(path) {
		return fmt.Errorf("the slots' folder %q is not a clean absolute path on a drive", path)
	}
	h, err := ntCreate(0, `\??\`+path, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening the slots' folder: %w", err)
	}
	defer windows.CloseHandle(h)
	if err := isFolder(h); err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	if err := checkOwner(h, service); err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	got, err := readList(h)
	if err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	head, aces, err := splitList(got)
	if err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	if strings.Contains(head, "P") {
		return fmt.Errorf("the slots' folder's list is protected: %s", got)
	}
	rest, _ := dropStat(aces)
	for _, a := range rest {
		if !inheritedEntry(a) {
			return fmt.Errorf("the slots' folder has an entry of its own: %s", a)
		}
	}
	var want strings.Builder
	want.WriteString(head)
	for _, r := range runners {
		want.WriteString(statEntry(r))
	}
	want.WriteString(strings.Join(rest, ""))
	n, err := launcher.NormalList(want.String())
	if err != nil {
		return err
	}
	if launcher.SameList(got, n) {
		return nil
	}
	if err := setList(h, want.String()); err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	return nil
}

// inheritedEntry says whether ace (normal form) is inherited: its flags
// hold ID.
func inheritedEntry(ace string) bool {
	parts := strings.Split(strings.Trim(ace, "()"), ";")
	if len(parts) < 2 {
		return false
	}
	f := parts[1]
	for i := 0; i+1 < len(f); i += 2 {
		if f[i:i+2] == "ID" {
			return true
		}
	}
	return false
}

// RemoveRunsEntries removes the runners' stat entries an earlier start
// set on the slots' folder at path, and nothing else: while git
// transfers are off the folder is not judged, as before them. A folder
// without such entries is only read; one that can't be opened or read
// is left as it is (the error says why). The folder is opened without
// following a link. An entry is known as a stat entry by its form alone
// (a plain allow of 0x80 for one local account, not inherited): one
// that an administrator wrote in the same form is removed too.
func RemoveRunsEntries(path string) error {
	if !cleanDrivePath(path) {
		return fmt.Errorf("the slots' folder %q is not a clean absolute path on a drive", path)
	}
	h, err := ntCreate(0, `\??\`+path, windows.FILE_TRAVERSE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening the slots' folder: %w", err)
	}
	defer windows.CloseHandle(h)
	if err := isFolder(h); err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	got, err := readList(h)
	if err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	head, aces, err := splitList(got)
	if err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	rest, sids := dropStat(aces)
	if len(sids) == 0 {
		return nil
	}
	w, err := ntCreate(h, "", windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
	if err != nil {
		return fmt.Errorf("opening the slots' folder to set its list: %w", err)
	}
	defer windows.CloseHandle(w)
	if err := setList(w, head+strings.Join(rest, "")); err != nil {
		return fmt.Errorf("the slots' folder: %w", err)
	}
	return nil
}
