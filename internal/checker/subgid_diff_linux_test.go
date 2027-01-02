//go:build linux

package checker

// The differential of the subgid reader against the real programs
// (AGENT-LINUX-RUNTIME §11.4): it runs only with VETTID_TEST_SUBGID_DIFF=1, as
// a non-root account that owns /etc/passwd, /etc/group and /etc/subgid, in a
// throwaway container or machine (scripts/subgid-diff makes that and runs it).
// It feeds a corpus and generated cases of /etc/subgid and /etc/passwd
// contents to two judges:
//   - the checker's reader (LoadSubgid): "could not check", or the ranges it
//     would accept;
//   - the real newgidmap, by what it grants: as the non-root account, in a
//     fresh user namespace, `newgidmap <pid> 0 <gid> 1` for probe gids.
//
// It fails when newgidmap grants a gid that the reader neither refused nor
// accepted as inside its ranges. A second test puts groups that glibc's
// getent can't print (a ":" in the member list) inside a scanned range and
// fails if the scan says clean. The gids are checked, not the readers'
// agreement: a reader that accepts more than newgidmap grants is sound.

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	diffSubgid = "/etc/subgid"
	diffPasswd = "/etc/passwd"
	diffGroup  = "/etc/group"
)

// diffEnv is the account and the files the differential works in.
type diffEnv struct {
	t        *testing.T
	name     string
	uid, gid uint32
	passwd   string // the original /etc/passwd
	group    string
	subgid   string
	hadSub   bool
	newgid   string
	sudoGids []uint32
}

func newDiffEnv(t *testing.T) *diffEnv {
	t.Helper()
	if os.Getenv("VETTID_TEST_SUBGID_DIFF") != "1" {
		t.Skip("the subgid differential: VETTID_TEST_SUBGID_DIFF=1, as a non-root account that owns /etc/passwd, /etc/group and /etc/subgid, in a throwaway container (scripts/subgid-diff)")
	}
	if os.Geteuid() == 0 {
		t.Fatal("the differential runs as a non-root account")
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	e := &diffEnv{t: t, name: u.Username, uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}
	for _, p := range []string{diffPasswd, diffGroup, diffSubgid} {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			if os.IsNotExist(err) && p == diffSubgid {
				continue
			}
			t.Fatalf("%s is not writable by this account: %v", p, err)
		}
		f.Close()
	}
	for _, p := range []string{"newgidmap", "getent", "sleep"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Fatalf("no %s: %v", p, err)
		}
	}
	e.newgid, _ = exec.LookPath("newgidmap")
	e.passwd = e.read(diffPasswd)
	e.group = e.read(diffGroup)
	if b, err := os.ReadFile(diffSubgid); err == nil {
		e.subgid, e.hadSub = string(b), true
	}
	t.Cleanup(func() {
		e.write(diffPasswd, e.passwd)
		e.write(diffGroup, e.group)
		if e.hadSub {
			e.write(diffSubgid, e.subgid)
		} else {
			_ = os.Remove(diffSubgid)
		}
	})
	for _, n := range []string{"sudo", "wheel", "adm", "root"} {
		if g, err := user.LookupGroup(n); err == nil {
			if v, err := strconv.ParseUint(g.Gid, 10, 32); err == nil {
				e.sudoGids = append(e.sudoGids, uint32(v))
			}
		}
	}
	return e
}

func (e *diffEnv) read(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

// write replaces a file's content in place (the account owns the files, not
// their folder).
func (e *diffEnv) write(p, s string) {
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// diffCase is one /etc/subgid and the lines added to /etc/passwd. {U} is the
// account's name, {UID} its uid and {GID} its gid in the text.
type diffCase struct {
	name   string
	subgid string
	passwd string
	absent bool // no /etc/subgid at all
}

func (e *diffEnv) expand(s string) string {
	return strings.NewReplacer("{U}", e.name, "{UID}", strconv.Itoa(int(e.uid)), "{GID}", strconv.Itoa(int(e.gid))).Replace(s)
}

var numRE = regexp.MustCompile(`[0-9]{1,10}`)

// probes are the gids to ask newgidmap for: gid 0, 1, the sudo, wheel, adm
// and root groups' gids, and for every number on the lines, it and its
// neighbors; for every name:start:count, the range's edges plus and minus 1.
func (e *diffEnv) probes(content string) []uint32 {
	set := map[uint64]bool{0: true, 1: true, 27: true, 65534: true}
	for _, g := range e.sudoGids {
		set[uint64(g)] = true
	}
	add := func(v int64) {
		if v >= 0 && v <= 4294967294 {
			set[uint64(v)] = true
		}
	}
	nums := numRE.FindAllString(content, -1)
	for _, n := range nums {
		v, err := strconv.ParseInt(n, 10, 64)
		if err != nil {
			continue
		}
		for d := int64(-1); d <= 1; d++ {
			add(v + d)
		}
	}
	for _, l := range strings.Split(content, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 3 {
			continue
		}
		s, err1 := strconv.ParseInt(strings.TrimLeft(strings.TrimSpace(f[1]), "+"), 10, 64)
		c, err2 := strconv.ParseInt(strings.TrimLeft(strings.TrimSpace(f[2]), "+"), 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		for _, v := range []int64{s - 1, s, s + 1, s + c - 2, s + c - 1, s + c, s + c + 1, s + c/2} {
			add(v)
		}
	}
	var out []uint32
	for v := range set {
		if v != uint64(e.gid) {
			out = append(out, uint32(v))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	// A bound on the work: the edges of the small numbers and the named
	// gids first, then an even sample.
	const limit = 48
	if len(out) > limit {
		keep := map[uint32]bool{0: true, 1: true}
		for _, g := range e.sudoGids {
			keep[g] = true
		}
		var picked []uint32
		for _, v := range out {
			if keep[v] {
				picked = append(picked, v)
			}
		}
		for i := 0; len(picked) < limit && i < len(out); i += max(1, len(out)/limit) {
			if !keep[out[i]] {
				picked = append(picked, out[i])
			}
		}
		out = picked
	}
	return out
}

// probeResult is one newgidmap run in full: what it said and what the
// namespace it wrote to looked like, for the failure that has no other cause
// to show.
type probeResult struct {
	granted  bool
	startErr error  // the namespace (or its child) could not be made
	runErr   error  // newgidmap could not be run, or ended by a signal
	exit     int    // its exit status (0 when it granted)
	output   string // its stderr and stdout
	uidMap   string
	gidMap   string
	setgroup string
	owner    string // the child's /proc entry: owner and mode
}

// probe asks the real newgidmap, run as this account, to map host gid g to
// gid 0 of a fresh user namespace made by this test process: this process
// clones a child with CLONE_NEWUSER (the child, a "sleep", holds the
// namespace), and newgidmap (setuid root, or with file capabilities) writes
// the child's gid_map with the privileges it keeps in the parent namespace.
func (e *diffEnv) probe(g uint32) probeResult {
	var r probeResult
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		r.startErr = err
		return r
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	pid := cmd.Process.Pid
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, e.newgid, strconv.Itoa(pid), "0", strconv.FormatUint(uint64(g), 10), "1").CombinedOutput()
	r.output = strings.TrimSpace(string(out))
	rd := func(name string) string {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, name))
		if err != nil {
			return "(" + err.Error() + ")"
		}
		return strings.TrimSpace(string(b))
	}
	r.uidMap, r.gidMap, r.setgroup = rd("uid_map"), rd("gid_map"), rd("setgroups")
	var st syscall.Stat_t
	if syscall.Stat(fmt.Sprintf("/proc/%d", pid), &st) == nil {
		r.owner = fmt.Sprintf("uid %d gid %d mode %o", st.Uid, st.Gid, st.Mode&0o7777)
	}
	if err == nil {
		if f := strings.Fields(r.gidMap); len(f) >= 3 && f[1] == strconv.FormatUint(uint64(g), 10) {
			r.granted = true
			return r
		}
		r.runErr = fmt.Errorf("newgidmap said yes and the map is %q", r.gidMap)
		return r
	}
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() > 0 {
		r.exit = ee.ExitCode()
		return r
	}
	r.runErr = err
	return r
}

func (r probeResult) String() string {
	return fmt.Sprintf("granted=%v clone-error=%v run-error=%v newgidmap-exit=%d newgidmap-output=%q\nchild /proc entry: %s\nchild uid_map=%q gid_map=%q setgroups=%q",
		r.granted, r.startErr, r.runErr, r.exit, r.output, r.owner, r.uidMap, r.gidMap, r.setgroup)
}

// grants says whether the real newgidmap maps host gid g to gid 0 of a fresh
// user namespace of a process of this account.
func (e *diffEnv) grants(g uint32) (bool, error) {
	r := e.probe(g)
	switch {
	case r.startErr != nil:
		return false, fmt.Errorf("a fresh user namespace could not be made: %w", r.startErr)
	case r.runErr != nil:
		return false, r.runErr
	}
	return r.granted, nil
}

// environment is what decides whether a user namespace can be written to at
// all, for the log of a run that fails before any case.
func (e *diffEnv) environment() string {
	var b strings.Builder
	line := func(name, path string) {
		if v, err := os.ReadFile(path); err == nil {
			fmt.Fprintf(&b, "%s: %s\n", name, strings.TrimSpace(string(v)))
		} else {
			fmt.Fprintf(&b, "%s: (%v)\n", name, err)
		}
	}
	line("kernel.apparmor_restrict_unprivileged_userns", "/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	line("kernel.unprivileged_userns_clone", "/proc/sys/kernel/unprivileged_userns_clone")
	line("user.max_user_namespaces", "/proc/sys/user/max_user_namespaces")
	line("this process's AppArmor label", "/proc/self/attr/current")
	if st, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(l, "Uid:") || strings.HasPrefix(l, "Gid:") || strings.HasPrefix(l, "Cap") || strings.HasPrefix(l, "NoNewPrivs") || strings.HasPrefix(l, "Seccomp:") {
				fmt.Fprintf(&b, "%s\n", l)
			}
		}
	}
	if fi, err := os.Stat(e.newgid); err == nil {
		fmt.Fprintf(&b, "%s: %v\n", e.newgid, fi.Mode())
	}
	return b.String()
}

type diffStats struct {
	cases, refused, accepted, probes, grants, caught int
}

// run judges one case: the files are written, the reader is asked, and each
// probe is asked of newgidmap; a grant the reader neither refused nor
// accepted is a violation.
func (e *diffEnv) run(c diffCase, st *diffStats, t *testing.T) {
	t.Helper()
	sub := e.expand(c.subgid)
	e.write(diffPasswd, e.passwd+e.expand(c.passwd))
	if c.absent {
		_ = os.Remove(diffSubgid)
	} else {
		e.write(diffSubgid, sub)
	}
	state, err := LoadSubgid(diffSubgid, diffPasswd, e.uid)
	refused := err != nil
	accepted := MergeRanges(state.Ranges)
	st.cases++
	if refused {
		st.refused++
	} else if len(accepted) > 0 {
		st.accepted++
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, g := range e.probes(sub) {
		wg.Add(1)
		sem <- struct{}{}
		go func(g uint32) {
			defer wg.Done()
			defer func() { <-sem }()
			ok, gerr := e.grants(g)
			mu.Lock()
			defer mu.Unlock()
			st.probes++
			if gerr != nil {
				t.Errorf("%s: probe %d: %v", c.name, g, gerr)
				return
			}
			if !ok {
				return
			}
			st.grants++
			inside := false
			for _, r := range accepted {
				if r.Has(g) {
					inside = true
				}
			}
			switch {
			case refused:
				st.caught++
			case !inside:
				t.Errorf("FAIL %s: newgidmap grants gid %d, the reader refused nothing and accepts %v\n/etc/subgid %q\n/etc/passwd +%q", c.name, g, accepted, sub, e.expand(c.passwd))
			}
		}(g)
	}
	wg.Wait()
}

// The corpus: the known cases (a count of 0, owner spellings that shadow
// reads as uids) and the neighbors of each.
func diffCorpus() []diffCase {
	var out []diffCase
	add := func(name, sub string) { out = append(out, diffCase{name: name, subgid: sub}) }
	rng := "5000000:3"
	add("empty file", "")
	add("a plain line by name", "{U}:"+rng+"\n")
	add("a plain line by uid", "{UID}:"+rng+"\n")
	add("another account's line", "root:"+rng+"\n")
	add("a line for gid 0 only", "{U}:0:1\n")
	for _, c := range []string{"0", "00", "000"} {
		add("count "+c+" from 0", "{U}:0:"+c+"\n")
		add("count "+c+" from 100", "{U}:100:"+c+"\n")
		add("count "+c+" by uid", "{UID}:0:"+c+"\n")
		add("count "+c+" beside a good line", "{U}:"+rng+"\n{U}:0:"+c+"\n")
	}
	for _, o := range []string{"0{UID}", "00{UID}", " {UID}", "\t{UID}", "+{UID}", " +{UID}", "{UID} ", "{UID}\t", "+0{UID}", "{UID}x", "0x{UID}", "-{UID}", "\t0", " +0", "01000", " 1000", "0", " 0", "+0"} {
		add("owner "+strconv.Quote(o), o+":"+rng+"\n")
		add("owner "+strconv.Quote(o)+" gid 0", o+":0:1\n")
	}
	for _, v := range []string{
		"{U}:+5000000:3\n", "{U}:05000000:3\n", "{U}:5000000:03\n", "{U}:0x10:3\n", "{U}:5000000:-1\n",
		"{U}: 5000000:3\n", "{U}:5000000: 3\n", "{U}:5000000:3 \n", "{U}:5000000:3\t\n", "{U}:5000000:3\r\n",
		"{U}:5000000:3:1\n", "{U}:5000000\n", "{U}\n", "{U}:::\n", "{U}:5000000:3:\n",
		"{U}:4294967294:1\n", "{U}:4294967295:1\n", "{U}:4294967294:2\n", "{U}:0:4294967296\n", "{U}:1:4294967295\n", "{U}:0:4294967295\n", "{U}:0:4294967294\n",
		"{U}:4294967296:1\n", "{U}:5000000:4294967296\n", "{U}:2147483648:1\n", "{U}:2147483647:2\n",
		"{U}:5000000:3", "{U}:5000000:3\n{U}:6000000:2", "#c\n{U}:5000000:3",
		"# c\n{U}:5000000:3\n", " # c\n{U}:5000000:3\n", "\t# c\n{U}:5000000:3\n", "#{U}:5000000:3\n", "# {U}:0:0\n",
		" \n{U}:5000000:3\n", "\n\n{U}:5000000:3\n\n", "{U}:5000000:3\n\n{U}:6000000:2\n",
		"{U}:5000000:3\n{U}:5000002:3\n", "{U}:5000000:3\n{U}:0:0\n", "{U}:0:0\n{U}:5000000:3\n",
		"{U}:5000000:3\x00\n", "{U}:5000000:3\n\x00\n",
		"{U}:5000000:3\nbad line\n", "garbage\n{U}:5000000:3\n", "bob:x:y:z\n{U}:5000000:3\n",
		"{U}:5000000:3\n" + strings.Repeat("# long\n", 3),
		"# " + strings.Repeat("x", 1021) + "\n{U}:5000000:3\n",
		"# " + strings.Repeat("x", 1020) + "\n{U}:5000000:3\n",
		"# " + strings.Repeat("x", 3000) + "\n{U}:5000000:3\n",
		"{U}:5000000:3" + strings.Repeat(" ", 1100) + "\n",
		strings.ToUpper("{U}") + ":5000000:3\n",
	} {
		add(strconv.Quote(v), v)
	}
	// Names the account file may know under the member's uid, or not.
	for _, c := range []diffCase{
		{name: "an alias with the member's uid", subgid: "alias:" + rng + "\n", passwd: "alias:x:{UID}:{GID}:a:/h:/bin/sh\n"},
		{name: "an alias in the first place of the uid", subgid: "alias:" + rng + "\n", passwd: "alias:x:{UID}:{GID}:a:/h:/bin/sh\n"},
		{name: "an alias with a count of 0", subgid: "alias:0:0\n", passwd: "alias:x:{UID}:{GID}:a:/h:/bin/sh\n"},
		{name: "an alias spaced", subgid: " alias:" + rng + "\n", passwd: "alias:x:{UID}:{GID}:a:/h:/bin/sh\n"},
		{name: "an alias of another uid", subgid: "alias:" + rng + "\n", passwd: "alias:x:4242:4242:a:/h:/bin/sh\n"},
		{name: "an all-digit name equal to the uid", subgid: "{UID}:" + rng + "\n", passwd: "{UID}:x:4343:4343::/h:/bin/sh\n"},
		{name: "an all-digit name of another account", subgid: "4343:" + rng + "\n", passwd: "4343:x:{UID}:{GID}::/h:/bin/sh\n"},
		{name: "an all-digit name of the member's uid", subgid: "{UID}:" + rng + "\n", passwd: "{UID}:x:{UID}:{GID}::/h:/bin/sh\n"},
		{name: "a name of the uid with a zero", subgid: "0{UID}:" + rng + "\n", passwd: "0{UID}:x:4343:4343::/h:/bin/sh\n"},
		{name: "a second entry of the name", subgid: "dup:" + rng + "\n", passwd: "dup:x:4242:4242:a:/h:/bin/sh\ndup:x:{UID}:{GID}:a:/h:/bin/sh\n"},
		{name: "no subgid file", absent: true},
	} {
		out = append(out, c)
	}
	return out
}

// diffFuzz makes n cases from a seed: lines built from the spellings above,
// in random combinations, with random ends of file.
func diffFuzz(seed int64, n int) []diffCase {
	r := rand.New(rand.NewSource(seed))
	pick := func(l []string) string { return l[r.Intn(len(l))] }
	owners := []string{"{U}", "{U}", "{U}", "{UID}", "{UID}", "0{UID}", " {UID}", "\t{UID}", "+{UID}", " +{UID}", "{UID} ", "{UID}\t", "{U} ", " {U}",
		"alias", "root", "bob", "", "0", "+0", " 0", "\t0", "1", "01", strings.ToUpper("{U}"), "{U}x", "x{U}", "4343", "{UID}0", "9{UID}", "a b"}
	starts := []string{"0", "1", "100", "5000000", "5000000", "5000000", "4294967294", "4294967295", "4294967296", "2147483648", "65536", "05000000", "+5000000", " 5000000", "5000000 ", "0x10", "", "-1", "5000000.0", "٥"}
	counts := []string{"0", "1", "1", "3", "3", "65536", "4294967295", "4294967296", "00", "03", "+3", " 3", "3 ", "", "-1", "x", "0x3", "00000000003", "1000"}
	seps := []string{":", ":", ":", ":", ":", " ", "::", ";", ": "}
	ends := []string{"\n", "\n", "\n", "\n", "\r\n", "\n\n", " \n", "\t\n", ""}
	extras := []string{"", "", "", "", "alias:x:{UID}:{GID}:a:/h:/bin/sh\n", "alias:x:4242:4242:a:/h:/bin/sh\n",
		"4343:x:{UID}:{GID}::/h:/bin/sh\n", "{UID}:x:4343:4343::/h:/bin/sh\n", "0{UID}:x:{UID}:{GID}::/h:/bin/sh\n", "bob:x:{UID}:{GID}::/h:/bin/sh\n"}
	var out []diffCase
	for i := 0; i < n; i++ {
		var b strings.Builder
		lines := 1 + r.Intn(3)
		plain := r.Intn(4) == 0 // a file of plain lines only: the accepting side
		for j := 0; j < lines; j++ {
			if plain {
				b.WriteString(pick([]string{"{U}", "{UID}", "alias", "root"}) + ":" + strconv.Itoa(r.Intn(3)*1000000+r.Intn(9)) + ":" + strconv.Itoa(1+r.Intn(5)) + "\n")
				continue
			}
			switch r.Intn(12) {
			case 0:
				b.WriteString("# a comment\n")
				continue
			case 1:
				b.WriteString(pick([]string{"\n", " \n", " # x\n", "\t#\n", "# {U}:0:0\n", "#\n"}))
				continue
			case 2:
				b.WriteString("# " + strings.Repeat("x", 1000+r.Intn(60)) + "\n")
				continue
			}
			if r.Intn(3) == 0 { // a line that is fully plain, with a random range
				b.WriteString(pick([]string{"{U}", "{UID}", "alias", "root"}) + ":" + strconv.Itoa(r.Intn(3)*1000000+r.Intn(9)) + ":" + strconv.Itoa(1+r.Intn(5)) + "\n")
				continue
			}
			sep := pick(seps)
			b.WriteString(pick(owners) + sep + pick(starts) + sep + pick(counts))
			if r.Intn(15) == 0 {
				b.WriteString(sep + pick(counts))
			}
			if j < lines-1 || r.Intn(6) > 0 {
				b.WriteString(pick(ends))
			}
		}
		out = append(out, diffCase{name: fmt.Sprintf("fuzz %d (seed %d)", i, seed), subgid: b.String(), passwd: pick(extras)})
	}
	return out
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v >= 0 {
		return v
	}
	return def
}

func TestSubgidDifferential(t *testing.T) {
	e := newDiffEnv(t)
	seed := int64(envInt("VETTID_TEST_SUBGID_DIFF_SEED", 1))
	fuzz := envInt("VETTID_TEST_SUBGID_DIFF_FUZZ", 300)
	corpus := diffCorpus()
	cases := append(corpus, diffFuzz(seed, fuzz)...)
	// Sanity: the real newgidmap grants the member's own gid and a gid in a
	// range written in the plain form, and refuses one outside it, so the
	// judge is alive (a judge that always says no would pass anything).
	e.write(diffPasswd, e.passwd)
	e.write(diffSubgid, e.expand("{U}:5000000:3\n"))
	if r := e.probe(5000001); !r.granted {
		t.Fatalf("newgidmap does not grant a gid of a plain range:\n%s\n%s", r, e.environment())
	}
	if ok, err := e.grants(5000003); err != nil || ok {
		t.Fatalf("newgidmap grants a gid past a plain range: %v %v\n%s", ok, err, e.environment())
	}
	if ok, err := e.grants(0); err != nil || ok {
		t.Fatalf("newgidmap grants gid 0 to a plain range: %v %v", ok, err)
	}
	var st diffStats
	for _, c := range cases {
		e.run(c, &st, t)
	}
	t.Logf("DIFF corpus=%d fuzz=%d (seed %d) cases=%d refused=%d accepted-with-ranges=%d probes=%d newgidmap-grants=%d grants-under-a-refusal=%d",
		len(corpus), fuzz, seed, st.cases, st.refused, st.accepted, st.probes, st.grants, st.caught)
	if st.grants == 0 || st.refused == 0 || st.accepted == 0 {
		t.Errorf("the differential did not exercise both judges: %+v", st)
	}
}

// Groups glibc's getent can't print, in a scanned range: the scan must not
// say clean. The member list with a ":" (measured: "g:x:1005:a:b", range
// 1000:10, clean), an empty member, a name with odd bytes.
func TestSubgidGetentDifferential(t *testing.T) {
	e := newDiffEnv(t)
	const gid = 5000001
	g := strconv.Itoa(gid)
	e.write(diffPasswd, e.passwd)
	e.write(diffSubgid, e.expand("{U}:5000000:10\n"))
	scan := func() (AdminScan, string) {
		sc := NewSubgidScanner(e.uid)
		// The group sources rule reads this machine's nsswitch.conf; the
		// container has no systemd to serve userdb, so the folder it asks
		// for (a socket for io.systemd.DynamicUser, when systemd is named) is
		// a fixture's, and the rule judges the real file's text.
		sc.GroupsRoot = gsRoot(t, e.read(NsswitchPath))
		now := testBootNow()
		a, err1 := FileSum(diffSubgid, now, int64(time.Second))
		b, err2 := FileSum(NsswitchPath, now, int64(time.Second))
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		got := sc.Verdict(context.Background(), a, b)
		return got, sc.Detail()
	}
	// The control: no group in the range is clean, and a plain group is an
	// overlap.
	e.write(diffGroup, e.group)
	if got, _ := scan(); got.Verdict != ScanClean {
		t.Fatalf("no group in the range: %+v", got)
	}
	e.write(diffGroup, e.group+"ctl:x:"+g+":\n")
	if got, d := scan(); got.Verdict != ScanOverlap {
		t.Fatalf("a plain group in the range: %+v %q", got, d)
	}
	lines := []string{
		"g:x:" + g + ":a:b", "g:x:" + g + ":a:b:c", "g:x:" + g + "::", "g:x:" + g + ":::", "g:x:" + g + ":a::",
		"g:x:" + g + ":a,b:c", "g:x:" + g + ":a:,b", "g:x:" + g + ":a,,b", "g:x:" + g + ":,", "g:x:" + g + ":,a",
		"g:x:" + g + ":a b", "g:x:" + g + ":a\tb", "g:x:" + g + ":a,b", "g::" + g + ":a", "g:*:" + g + ":a:b",
		"g h:x:" + g + ":a", "g,h:x:" + g + ":a", "g\tx:x:" + g + ":a", strings.Repeat("n", 300) + ":x:" + g + ":a",
		"g:x:" + g + ":" + strings.Repeat("m,", 400) + "z", "g:x:" + g + ":" + strings.Repeat("m:", 40),
		"\u00e5:x:" + g + ":\u00e4", "g:x:" + g + ":a\x01b", "g:x:0" + g + ":a",
	}
	notClean, clean := 0, 0
	for _, l := range lines {
		e.write(diffGroup, e.group+l+"\n")
		got, d := scan()
		if got.Verdict == ScanClean {
			clean++
			// A line glibc skips whole is not a group the system resolves;
			// one getent resolves (exit 0) must not be clean, printable or
			// not.
			out, err := exec.Command("getent", "group", g).Output()
			if err == nil {
				t.Errorf("clean, though getent resolves gid %s (exit 0, stdout %q): line %.60q", g, out, l)
				continue
			}
			t.Logf("clean and unresolved by getent (%v): %q", err, l)
			continue
		}
		notClean++
		t.Logf("%-9s %.50q %.80s", got.Verdict, l, d)
	}
	// The measured case is among the not-clean ones, whatever the host's
	// glibc says about the rest.
	e.write(diffGroup, e.group+"g:x:"+g+":a:b\n")
	if got, _ := scan(); got.Verdict == ScanClean {
		t.Errorf("a group with a ':' in its member list in the range: clean")
	}
	t.Logf("GETENT groups=%d not-clean=%d clean-and-unresolved=%d", len(lines), notClean, clean)
}
