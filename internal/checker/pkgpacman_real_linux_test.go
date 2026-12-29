//go:build linux && pacmandiff

package checker

// The pacman backend against the container's real database
// (/var/lib/pacman), in a throwaway Arch Linux container, as root: the real
// NewPacman, not the fake. It runs only with VETTID_TEST_PACMAN_REAL=1 (the
// pacman-differential job). It checks real paths (pacman's program, a
// configuration file with a backup= record, and, with
// VETTID_TEST_PACMAN_REAL_POLKIT=1, polkitd and every .policy file) and
// requires each to come out ok, with no "could not check"; and it walks every
// local entry of the real database and reports which entries the allowlist
// refuses (the entry's name and the first offending byte or the long line's
// length, nothing of the content).

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const realDB = "/var/lib/pacman"

func TestPacmanRealDatabase(t *testing.T) {
	if os.Getenv("VETTID_TEST_PACMAN_REAL") != "1" {
		t.Skip("the real-database test: VETTID_TEST_PACMAN_REAL=1, as root, in a throwaway Arch Linux container")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root in a throwaway container")
	}
	// the walk of every local entry
	ents, err := os.ReadDir(filepath.Join(realDB, "local"))
	if err != nil {
		t.Fatal(err)
	}
	var total, zeroFiles, refusedFiles, refusedDesc int
	var lines []string
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		total++
		fb, ferr := os.ReadFile(filepath.Join(realDB, "local", e.Name(), "files"))
		db, derr := os.ReadFile(filepath.Join(realDB, "local", e.Name(), "desc"))
		switch {
		case ferr != nil:
			refusedFiles++
			lines = append(lines, fmt.Sprintf("entry %s: files unreadable", e.Name()))
		case len(fb) == 0:
			zeroFiles++
		default:
			if r := plainEntryReason(fb); r != "" {
				refusedFiles++
				lines = append(lines, fmt.Sprintf("entry %s: files refused: %s", e.Name(), r))
			}
		}
		if derr != nil {
			refusedDesc++
			lines = append(lines, fmt.Sprintf("entry %s: desc unreadable", e.Name()))
		} else if r := plainEntryReason(db); r != "" {
			refusedDesc++
			lines = append(lines, fmt.Sprintf("entry %s: desc refused: %s", e.Name(), r))
		}
	}
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Println("REFUSED " + l)
	}
	fmt.Printf("WALK entries=%d zero-byte-files=%d files-refused=%d desc-refused=%d\n", total, zeroFiles, refusedFiles, refusedDesc)
	// our reader over the whole real database
	pm := NewPacman()
	if err := pm.prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	lfd, err := pm.chain(append(append([]string(nil), pm.dbRel...), "local")...).Open()
	if err != nil {
		t.Fatal(err)
	}
	ix, err := pm.readLocal(context.Background(), lfd, map[string]bool{"/usr/bin/pacman": true})
	if err != nil || ix.filesBad != "" {
		t.Fatalf("our reader refuses the real database: entry %q: %v", ix.filesBad, err)
	}
	fmt.Printf("READER named=%d nameless-or-doubtful=%d\n", len(ix.byName), len(ix.bad))

	// the explicit paths: the right owner found, no "could not check"
	polkit := os.Getenv("VETTID_TEST_PACMAN_REAL_POLKIT") == "1"
	explicit := map[string]string{"/usr/bin/pacman": "pacman", "/etc/pacman.conf": "pacman"} // path: its owner
	var inputs []PkgInput
	c := NewPkgChecker()
	if polkit {
		pols, _ := filepath.Glob("/usr/share/polkit-1/actions/*.policy")
		if len(pols) == 0 {
			t.Fatal("polkit is meant to be installed, and has no .policy file")
		}
		for _, p := range pols {
			out, _, _, err := runProgram(context.Background(), "/usr/bin/pacman", "-Qqo", p)
			if err != nil || len(strings.Fields(string(out))) != 1 {
				t.Fatalf("pacman does not name one owner of %s: %v", p, err)
			}
			explicit[p] = strings.TrimSpace(string(out))
		}
		var polkitd string
		for _, p := range PolkitdPrograms {
			if _, err := os.Stat(p); err == nil {
				polkitd, explicit[p] = p, "polkit"
				break
			}
		}
		if polkitd == "" {
			t.Fatal("polkit is installed and its program is not where PolkitdPrograms looks")
		}
	} else {
		c.Polkitd = []string{"/usr/bin/pacman"} // no polkit here: pacman's own program picks the manager
	}
	var ex []string
	for p := range explicit {
		ex = append(ex, p)
	}
	sort.Strings(ex)
	got, err := pm.Lookup(context.Background(), ex)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	for _, p := range ex {
		e := got[p]
		if e.State != "" || len(e.Owners) != 1 || e.Owners[0] != explicit[p] {
			t.Errorf("%s: owners %v state %q, want %s", p, e.Owners, e.State, explicit[p])
		}
	}
	for _, p := range ex {
		inputs = append(inputs, PkgInput{Path: p, Kind: PkgHelper})
	}
	b, files, err := c.Check(context.Background(), inputs)
	if err != nil {
		t.Fatalf("the check was not made: %v", err)
	}
	if b.Name() != "pacman" {
		t.Fatalf("the manager is %s", b.Name())
	}
	if len(files) != len(inputs) {
		t.Fatalf("%d verdicts for %d paths", len(files), len(inputs))
	}
	for _, f := range files {
		// the image's /etc/pacman.conf is edited from the package's copy: changed
		// is right for it (the whole-image comparison below checks -Qkk agrees)
		if f.Status != PkgOK && !(f.Path == "/etc/pacman.conf" && f.Status == PkgChanged) {
			t.Errorf("%s: %s", f.Path, f.Status)
		}
	}

	// the whole image against pacman -Qkk
	tamper(t)
	listed := realListed(t)
	mism := realMismatches(t)
	var all []PkgInput
	var paths []string
	links, dirs := 0, 0
	for _, p := range listed {
		if strings.HasSuffix(p, "/") {
			dirs++
			continue
		}
		fi, err := os.Lstat(p)
		if err == nil && fi.Mode()&os.ModeSymlink != 0 {
			links++ // a link's answer is its target's, which -Qkk judges as another path
			continue
		}
		all = append(all, PkgInput{Path: p, Kind: PkgHelper})
		paths = append(paths, p)
	}
	_, verdicts, err := c.Check(context.Background(), all)
	if err != nil {
		t.Fatalf("the whole-image check was not made: %v", err)
	}
	hist := map[PkgStatus]int{}
	agree, changed, absent := 0, 0, 0
	for i, f := range verdicts {
		p := paths[i]
		hist[f.Status]++
		_, pacChanged := mism[p]
		switch {
		case f.Status == PkgAbsent:
			absent++ // -Qkk says "No such file or directory": not a content mismatch
		case f.Status == PkgOK && !pacChanged, f.Status == PkgChanged && pacChanged:
			agree++
			if pacChanged {
				changed++
			}
		default:
			t.Errorf("%s: we say %s, pacman -Qkk says mismatch=%v (%s)", p, f.Status, pacChanged, mism[p])
		}
	}
	if changed < 3 {
		t.Errorf("only %d changed files seen: the comparison proves little", changed)
	}
	keys := make([]string, 0, len(hist))
	for k, n := range hist {
		keys = append(keys, fmt.Sprintf("%s=%d", k, n))
	}
	sort.Strings(keys)
	fmt.Printf("IMAGE listed=%d files=%d dirs=%d links=%d agree=%d changed=%d absent=%d statuses=%s\n", len(listed), len(paths), dirs, links, agree, changed, absent, strings.Join(keys, ","))
	if !t.Failed() {
		fmt.Printf("PASS pacman-real: polkit=%v explicit=%d image=%d agree=%d changed=%d entries=%d\n", polkit, len(ex), len(paths), agree, changed, total)
	}
}

// tamper changes three files that no backup record covers (one appended to,
// one of the same size with other bytes, one emptied) so that -Qkk and the
// lookup both have changed files to agree on. They are throwaway container
// files.
func tamper(t *testing.T) {
	n := 0
	err := filepath.WalkDir("/usr/share", func(p string, d os.DirEntry, err error) error {
		if err != nil || n >= 3 || !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() < 8 || fi.Size() > 1<<16 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		switch n {
		case 0:
			b = append(b, 'x')
		case 1:
			b[0] ^= 0xff
		case 2:
			b = nil
		}
		if os.WriteFile(p, b, fi.Mode().Perm()) == nil {
			n++
		}
		return nil
	})
	if err != nil || n < 3 {
		t.Fatalf("tamper: %d %v", n, err)
	}
}

// realListed is every path the local database lists (pacman -Ql), once.
func realListed(t *testing.T) []string {
	out, _, err := bigRun("-Ql")
	if err != nil {
		t.Fatalf("pacman -Ql: %v", err)
	}
	seen := map[string]bool{}
	var l []string
	for _, line := range strings.Split(string(out), "\n") {
		_, p, ok := strings.Cut(line, " ")
		if ok && strings.HasPrefix(p, "/") && !seen[p] {
			seen[p] = true
			l = append(l, p)
		}
	}
	sort.Strings(l)
	return l
}

// realMismatches are the paths pacman -Qkk reports with a changed content: a
// checksum or size mismatch (of a plain file, or of a backup file: a
// configuration file edited since the package was installed is a changed file
// for the policy as well, which compares the file with the package's own
// record, not with the administrator's copy). Other findings (a time, a mode,
// an owner, a missing file) are not content, and are not what the check
// compares; the value is pacman's line for the path.
func realMismatches(t *testing.T) map[string]string {
	out, errb, err := bigRun("-Qkk")
	if err != nil {
		t.Fatalf("pacman -Qkk: %v", err)
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(out)+"\n"+string(errb), "\n") {
		// "warning: pkg: /path (SHA256 checksum mismatch)" and
		// "backup file: pkg: /path (SHA256 checksum mismatch)"
		if !strings.Contains(line, "checksum mismatch") && !strings.Contains(line, "Size mismatch") {
			continue
		}
		i := strings.Index(line, ": /")
		j := strings.LastIndex(line, " (")
		if i < 0 || j < i {
			t.Errorf("an unreadable -Qkk line: %q", line)
			continue
		}
		m[line[i+2:j]] = line[j+2 : len(line)-1]
	}
	return m
}

// bigRun runs pacman with an output that may pass runProgram's cap (this is
// the test, not the backend), and says what it printed; -Qkk exits 1 when it
// finds anything.
func bigRun(args ...string) (out, errb []byte, err error) {
	cmd := exec.Command("/usr/bin/pacman", args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin"}
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	if err := cmd.Run(); err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, nil, err
		}
	}
	return o.Bytes(), e.Bytes(), nil
}
