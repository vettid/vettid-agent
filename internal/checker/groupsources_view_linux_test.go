//go:build linux

package checker

// The run helper's view of /run/systemd/userdb (AGENT-LINUX-RUNTIME §11.4,
// "Group sources"): ReadGroupSources reads the folder it is given, the real
// one or <view>/userdb, by names and lstat only, and a view that is not as
// the unit makes it refuses when systemd is named, never falling back to the
// real folder.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const viewNss = "passwd: files\ngroup: files systemd\n"

// viewOf makes a view as the unit does: <dir>/view, 0700, holding userdb,
// with the entries given (stockServices' base names when none); the view
// folder is owned by the test's own account, which stands for root.
func viewOf(t *testing.T, entries ...string) (view, userdb string) {
	t.Helper()
	old := viewRootUID
	viewRootUID = uint32(os.Getuid())
	t.Cleanup(func() { viewRootUID = old })
	view = filepath.Join(t.TempDir(), "view")
	userdb = filepath.Join(view, "userdb")
	if err := os.MkdirAll(userdb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(view, 0o700); err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		entries = stockServices
	}
	for _, e := range entries {
		p := filepath.Join(userdb, filepath.Base(e))
		var err error
		if n := filepath.Base(e); n == "io.systemd.DropIn" || n == "io.systemd.NameServiceSwitch" {
			err = os.Symlink("io.systemd.Multiplexer", p)
		} else {
			err = unix.Mknod(p, unix.S_IFSOCK|0o644, 0)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(view, 0o700); _ = os.Chmod(userdb, 0o755) })
	return view, userdb
}

// The reading of the view and of the real folder agree when the folders hold
// the same entries, and the paths in a refusal are the real ones.
func TestGroupSourcesViewAgreesWithTheRealFolder(t *testing.T) {
	_, userdb := viewOf(t)
	root := gsRoot(t, viewNss, stockServices...)
	real, view := ReadGroupSources(root, ""), ReadGroupSources(root, userdb)
	if real.Refuse || view.Refuse || real.Digest != view.Digest {
		t.Fatalf("real %+v, view %+v", real, view)
	}
	// An entry of the digest's concern changes both the same way.
	_, userdb2 := viewOf(t, append([]string{"/x/io.example.A"}, stockServices...)...)
	root2 := gsRoot(t, viewNss, append([]string{"/run/systemd/userdb/io.example.A"}, stockServices...)...)
	r2, v2 := ReadGroupSources(root2, ""), ReadGroupSources(root, userdb2)
	if !r2.Refuse || !v2.Refuse || r2.Detail != v2.Detail || r2.Digest != v2.Digest || r2.Digest == real.Digest {
		t.Errorf("real %+v, view %+v", r2, v2)
	}
	if v2.Detail != "systemd:/run/systemd/userdb/io.example.A" {
		t.Errorf("the detail names %q, not the real path", v2.Detail)
	}
}

// With systemd named, a listing without io.systemd.DynamicUser refuses: PID 1
// always serves it, so it is a view that is not whole.
func TestGroupSourcesNoDynamicUserRefuses(t *testing.T) {
	var without []string
	for _, s := range stockServices {
		if filepath.Base(s) != dynamicUserService {
			without = append(without, s)
		}
	}
	_, userdb := viewOf(t, without...)
	root := gsRootBare(t, viewNss, without...)
	for name, ud := range map[string]string{"real folder": "", "view": userdb} {
		if gs := ReadGroupSources(root, ud); !gs.Refuse || gs.Detail != DetailUserdbNoDynamicUser {
			t.Errorf("%s: %+v", name, gs)
		}
	}
	// systemd not named: nothing of it is read as a source.
	if gs := ReadGroupSources(gsRootBare(t, "passwd: files\ngroup: files\n"), userdb); gs.Refuse {
		t.Errorf("systemd not named: %+v", gs)
	}
}

// The view folder is there and empty (its bind is not), or is not there: no
// fall back to the real folder, which has everything.
func TestGroupSourcesViewMissingOrEmptyRefuses(t *testing.T) {
	root := gsRoot(t, viewNss, stockServices...)
	view, userdb := viewOf(t)
	for name, c := range map[string]struct {
		prep   func()
		detail string
	}{
		"empty view":       {func() { os.RemoveAll(userdb); os.Mkdir(userdb, 0o755) }, DetailUserdbNoDynamicUser},
		"bind removed":     {func() { os.RemoveAll(userdb) }, DetailUserdbViewMissing},
		"view removed":     {func() { os.RemoveAll(view) }, DetailUserdbViewMissing},
		"view is a link":   {func() { os.RemoveAll(view); os.Symlink(t.TempDir(), view) }, DetailUserdbViewUnsafe},
		"userdb is a file": {func() { os.RemoveAll(view); os.MkdirAll(view, 0o700); os.WriteFile(userdb, nil, 0o644) }, DetailUserdbViewUnsafe},
		"userdb is a link": {func() {
			os.RemoveAll(view)
			os.MkdirAll(view, 0o700)
			os.Symlink(filepath.Join(root, "run/systemd/userdb"), userdb)
		}, DetailUserdbViewUnsafe},
		"view is a file":    {func() { os.RemoveAll(view); os.WriteFile(view, nil, 0o600) }, DetailUserdbViewUnsafe},
		"view mode 0755":    {func() { os.Chmod(view, 0o755) }, DetailUserdbViewUnsafe},
		"view mode 0750":    {func() { os.Chmod(view, 0o750) }, DetailUserdbViewUnsafe},
		"view mode 0500":    {func() { os.Chmod(view, 0o500) }, DetailUserdbViewUnsafe},
		"userdb group-writ": {func() { os.Chmod(userdb, 0o775) }, DetailUserdbViewUnsafe},
		"userdb other-writ": {func() { os.Chmod(userdb, 0o757) }, DetailUserdbViewUnsafe},
		"another owner":     {func() { viewRootUID++ }, DetailUserdbViewUnsafe},
	} {
		c.prep()
		gs := ReadGroupSources(root, userdb)
		if !gs.Refuse || gs.Detail != c.detail {
			t.Errorf("%s: %+v, want %s", name, gs, c.detail)
		}
		if !UserdbViewDetail(gs.Detail) {
			t.Errorf("%s: %q is not a view detail", name, gs.Detail)
		}
		_ = os.Chmod(view, 0o700)
		_ = os.Chmod(userdb, 0o755)
		view, userdb = viewOf(t) // a fresh one for the next
	}
}

// The view's reading opens nothing but the folder it lists: no entry of it
// is connected to or opened (lstat and readlink only), and every descriptor
// the rule opens is O_CLOEXEC (read and list functions open with it).
func TestGroupSourcesViewEntriesAreOnlyLstatted(t *testing.T) {
	_, userdb := viewOf(t)
	root := gsRoot(t, viewNss, stockServices...)
	var seen []string
	defer func(l func(string) (os.FileInfo, error)) { lstatEntry = l }(lstatEntry)
	lstatEntry = func(p string) (os.FileInfo, error) { seen = append(seen, p); return os.Lstat(p) }
	if gs := ReadGroupSources(root, userdb); gs.Refuse {
		t.Fatalf("%+v", gs)
	}
	if len(seen) == 0 {
		t.Fatal("no entry looked at")
	}
	for _, p := range seen {
		if filepath.Dir(p) != userdb {
			t.Errorf("looked at %s, outside the view", p)
		}
	}
}

// Every open the reading makes is O_CLOEXEC and by unix.Open, which is where a
// descriptor could reach a program the helper starts; it never connects to a
// socket. The source is read for it: a new open in the file must say so.
func TestGroupSourcesOpensAreCloexecAndNothingConnects(t *testing.T) {
	src, err := os.ReadFile("groupsources_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	opens := 0
	for i, l := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "//") {
			continue
		}
		if strings.Contains(l, "unix.Open(") {
			opens++
			if !strings.Contains(l, "O_CLOEXEC") {
				t.Errorf("line %d opens without O_CLOEXEC: %s", i+1, l)
			}
		}
		for _, bad := range []string{"os.Open(", "os.OpenFile(", "net.Dial", "net.Listen", "unix.Socket(", "unix.Connect(", "unix.Openat("} {
			if strings.Contains(l, bad) {
				t.Errorf("line %d: %s", i+1, l)
			}
		}
	}
	if opens != 2 {
		t.Errorf("%d opens in the file; the test knows two (the file and the folder reads)", opens)
	}
}

const filesOnlyNss = "passwd: files\ngroup: files\n"

// A view that is given and is bad refuses whatever nsswitch.conf names: with
// the files only (no systemd, no sss) the refusal is the same, and its detail
// is the view's (checked first, before any other source).
func TestGroupSourcesBadViewRefusesWhateverNsswitchSays(t *testing.T) {
	for _, nss := range []string{filesOnlyNss, viewNss, "passwd: files\ngroup: files sss\n"} {
		root := gsRootBare(t, nss)
		view, userdb := viewOf(t)
		for name, c := range map[string]struct {
			prep   func()
			detail string
		}{
			"view removed":   {func() { os.RemoveAll(view) }, DetailUserdbViewMissing},
			"bind removed":   {func() { os.RemoveAll(userdb) }, DetailUserdbViewMissing},
			"view mode 0755": {func() { os.Chmod(view, 0o755) }, DetailUserdbViewUnsafe},
			"another owner":  {func() { viewRootUID++ }, DetailUserdbViewUnsafe},
			"userdb 0777":    {func() { os.Chmod(userdb, 0o777) }, DetailUserdbViewUnsafe},
		} {
			c.prep()
			if gs := ReadGroupSources(root, userdb); !gs.Refuse || gs.Detail != c.detail {
				t.Errorf("nsswitch %q, %s: %+v, want %s", nss, name, gs, c.detail)
			}
			_ = os.Chmod(view, 0o700)
			_ = os.Chmod(userdb, 0o755)
			view, userdb = viewOf(t)
		}
		// The real folder is not given a view: no view check, as before.
		if gs := ReadGroupSources(gsRoot(t, filesOnlyNss, stockServices...), ""); gs.Refuse {
			t.Errorf("the real folder with the files only: %+v", gs)
		}
	}
}

// io.systemd.DynamicUser counts only when the lstat of it saw a socket: listed
// and gone at the lstat, or not a socket, is not there.
func TestGroupSourcesDynamicUserMustBeSeenAsASocket(t *testing.T) {
	root := gsRoot(t, viewNss, stockServices...)
	_, userdb := viewOf(t)
	defer func(old func(string) (os.FileInfo, error)) { lstatEntry = old }(lstatEntry)
	for name, f := range map[string]func(string) (os.FileInfo, error){
		"gone at the lstat": func(p string) (os.FileInfo, error) {
			if filepath.Base(p) == dynamicUserService {
				return nil, os.ErrNotExist
			}
			return os.Lstat(p)
		},
		"not a socket": func(p string) (os.FileInfo, error) {
			if filepath.Base(p) == dynamicUserService {
				return os.Lstat(filepath.Dir(p))
			}
			return os.Lstat(p)
		},
	} {
		lstatEntry = f
		for who, ud := range map[string]string{"real": "", "view": userdb} {
			if gs := ReadGroupSources(root, ud); !gs.Refuse {
				t.Errorf("%s, %s: %+v", name, who, gs)
			}
		}
	}
	lstatEntry = os.Lstat
	if gs := ReadGroupSources(root, userdb); gs.Refuse {
		t.Errorf("a socket: %+v", gs)
	}
}

// A refusal comes before any digest is compared or recorded, at every caller.
func TestGroupSourcesRefusalBeforeAnyDigest(t *testing.T) {
	root := gsRootBare(t, filesOnlyNss)
	view, userdb := viewOf(t)
	os.RemoveAll(view)
	// The around-reading: the scan is not run and no second reading is
	// compared.
	ran := false
	gs, changed := aroundGroupSources(root, userdb, func() { ran = true })
	if !gs.Refuse || changed || ran {
		t.Errorf("around: %+v changed %v ran %v", gs, changed, ran)
	}
	// The scanner (the checker's, the helper's): nothing of the reading is
	// kept, so a later good one is not "changed" against a refused one.
	sc := &SubgidScanner{GroupsRoot: root, GroupsUserdb: userdb}
	if a := sc.VerdictWith(context.Background(), "s", "n", gs); a.Verdict != ScanUndecided || a.Reason != ScanReasonGroupsSource {
		t.Errorf("verdict %+v", a)
	}
	if sc.done || sc.gsrc != "" || sc.sub != "" {
		t.Errorf("the scanner kept something from a refused reading: %+v", sc)
	}
	fx := newScanFx(t, "alice:100000:10\n")
	// Policycheck with the real folder (no view) over a refusing root too.
	p := UnbuiltPolicyScan(InputsUnder(gsRootBare(t, "passwd: files\ngroup: files ldap\n")), fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, nil)(context.Background())
	if p.GroupSrc != "" {
		t.Errorf("policycheck recorded %q from a refused reading", p.GroupSrc)
	}
	// And one that passes records it.
	if q := UnbuiltPolicyScan(InputsUnder(gsRootBare(t, filesOnlyNss)), fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, nil)(context.Background()); q.GroupSrc == "" {
		t.Error("a reading that passes recorded no digest")
	}
}
