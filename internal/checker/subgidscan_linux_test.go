//go:build linux

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A scan over files in a temporary folder and a fake getent that resolves the
// gids in `resolved` and records every call.
type scanFx struct {
	t        *testing.T
	dir      string
	sc       *SubgidScanner
	calls    [][]string // the keys of each call
	resolved map[uint32]string
	// override, when set, answers instead of the lookup (the call's number
	// from 1, its keys).
	override func(ctx context.Context, n int, keys []string) ([]byte, int, error)
	// hook runs at the start of every call.
	hook func(n int)
}

const fxPasswd = "root:x:0:0:r:/root:/bin/sh\nalice:x:1000:1000:a:/home/alice:/bin/sh\nbob:x:1001:1001:b:/home/bob:/bin/sh\n"

func newScanFx(t *testing.T, subgid string) *scanFx {
	t.Helper()
	dir := t.TempDir()
	fx := &scanFx{t: t, dir: dir, resolved: map[uint32]string{}}
	fx.write("passwd", fxPasswd)
	fx.write("nsswitch.conf", "group: files\n")
	if subgid != "" {
		fx.write("subgid", subgid)
	}
	fx.sc = &SubgidScanner{UID: 1000, Passwd: fx.path("passwd"), Subgid: fx.path("subgid"), Nsswitch: fx.path("nsswitch.conf"), Getent: fx.getent, GroupsRoot: passRoot(t)}
	return fx
}

func (fx *scanFx) path(n string) string { return filepath.Join(fx.dir, n) }

func (fx *scanFx) write(n, s string) {
	fx.t.Helper()
	if err := os.WriteFile(fx.path(n), []byte(s), 0o644); err != nil {
		fx.t.Fatal(err)
	}
}

func (fx *scanFx) getent(ctx context.Context, args []string) ([]byte, int, error) {
	if len(args) < 2 || args[0] != "group" {
		fx.t.Errorf("getent called with %v", args[:min(len(args), 3)])
	}
	keys := args[1:]
	fx.calls = append(fx.calls, append([]string(nil), keys...))
	if fx.hook != nil {
		fx.hook(len(fx.calls))
	}
	if fx.override != nil {
		return fx.override(ctx, len(fx.calls), keys)
	}
	var out strings.Builder
	n := 0
	for _, k := range keys {
		v, _ := strconv.ParseUint(k, 10, 32)
		if name, ok := fx.resolved[uint32(v)]; ok {
			fmt.Fprintf(&out, "%s:x:%d:\n", name, v)
			n++
		}
	}
	if n == len(keys) {
		return []byte(out.String()), 0, nil
	}
	return []byte(out.String()), 2, nil
}

func (fx *scanFx) digests() (string, string) {
	fx.t.Helper()
	now := testBootNow()
	a, err1 := FileSum(fx.path("subgid"), now, int64(time.Second))
	b, err2 := FileSum(fx.path("nsswitch.conf"), now, int64(time.Second))
	if err1 != nil || err2 != nil {
		fx.t.Fatal(err1, err2)
	}
	return a, b
}

func (fx *scanFx) verdict() AdminScan {
	fx.t.Helper()
	a, b := fx.digests()
	return fx.sc.Verdict(context.Background(), a, b)
}

func (fx *scanFx) totalKeys() int {
	n := 0
	for _, c := range fx.calls {
		n += len(c)
	}
	return n
}

func TestScanNoRangesNoLookup(t *testing.T) {
	for name, content := range map[string]string{
		"no file":                "",
		"an empty file":          "\n",
		"another member's range": "bob:100000:65536\n",
		"comments":               "# alice:100000:65536\n",
	} {
		fx := newScanFx(t, content)
		if got := fx.verdict(); got != (AdminScan{Verdict: ScanClean}) || len(fx.calls) != 0 {
			t.Errorf("%s: %+v, %d calls", name, got, len(fx.calls))
		}
	}
}

func TestScanAsksForEveryGidByKey(t *testing.T) {
	fx := newScanFx(t, "alice:100:3\nbob:5000:9\nalice:200:2\n")
	if got := fx.verdict(); got.Verdict != ScanClean {
		t.Fatalf("%+v", got)
	}
	want := [][]string{{"100", "101", "102", "200", "201"}}
	if !reflect.DeepEqual(fx.calls, want) {
		t.Fatalf("%v", fx.calls)
	}
}

// Ranges that overlap or touch are looked up once.
func TestScanMergesRanges(t *testing.T) {
	fx := newScanFx(t, "alice:100:10\nalice:105:10\nalice:115:5\n1000:100:3\n")
	if got := fx.verdict(); got.Verdict != ScanClean || fx.totalKeys() != 20 {
		t.Fatalf("%+v, %d keys", got, fx.totalKeys())
	}
}

func TestScanBatches(t *testing.T) {
	for name, c := range map[string]struct {
		file string
		want []int
	}{
		"4095":                    {"alice:1000:4095\n", []int{4095}},
		"4096":                    {"alice:1000:4096\n", []int{4096}},
		"4097":                    {"alice:1000:4097\n", []int{4096, 1}},
		"8192":                    {"alice:1000:8192\n", []int{4096, 4096}},
		"8193":                    {"alice:1000:8193\n", []int{4096, 4096, 1}},
		"65536":                   {"alice:524288:65536\n", repeat(4096, 16)},
		"two ranges fill a batch": {"alice:1000:4000\nalice:900000:200\n", []int{4096, 104}},
	} {
		fx := newScanFx(t, c.file)
		if got := fx.verdict(); got.Verdict != ScanClean {
			t.Errorf("%s: %+v", name, got)
		}
		var sizes []int
		for _, k := range fx.calls {
			sizes = append(sizes, len(k))
		}
		if !reflect.DeepEqual(sizes, c.want) {
			t.Errorf("%s: batches %v", name, sizes)
		}
	}
	// The keys run in order and none is lost or doubled across the batches.
	fx := newScanFx(t, "alice:1000:4097\n")
	fx.verdict()
	if len(fx.calls) != 2 {
		t.Fatalf("%d calls", len(fx.calls))
	}
	if fx.calls[0][0] != "1000" || fx.calls[0][4095] != "5095" || fx.calls[1][0] != "5096" {
		t.Errorf("%s %s %s", fx.calls[0][0], fx.calls[0][4095], fx.calls[1][0])
	}
}

func repeat(n, times int) []int {
	out := make([]int, times)
	for i := range out {
		out[i] = n
	}
	return out
}

// A resolved gid inside a range is an overlap that names the range (as the
// file gave it) and the group, in any batch, and stops the scan.
func TestScanOverlapNamesRangeAndGroup(t *testing.T) {
	fx := newScanFx(t, "alice:1000:100\nalice:524288:65536\n")
	fx.resolved[524288+5000] = "sssd-group"
	got := fx.verdict()
	if got != (AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}) {
		t.Fatalf("%+v", got)
	}
	if d := fx.sc.Detail(); d != "range 524288:65536 holds gid 529288, group sssd-group" || fx.sc.Group() != "sssd-group" {
		t.Errorf("%q %q", d, fx.sc.Group())
	}
	// 100 + 4096 + (5000-4096+100...) the second batch holds it; later ones
	// are not asked.
	if len(fx.calls) != 2 {
		t.Errorf("%d calls", len(fx.calls))
	}
}

func TestScanOverlapInTheFirstAndLastGid(t *testing.T) {
	for _, g := range []uint32{100, 109} {
		fx := newScanFx(t, "alice:100:10\n")
		fx.resolved[g] = "g"
		if got := fx.verdict(); got.Verdict != ScanOverlap {
			t.Errorf("%d: %+v", g, got)
		}
	}
	for _, g := range []uint32{99, 110} {
		fx := newScanFx(t, "alice:100:10\n")
		fx.resolved[g] = "g"
		if got := fx.verdict(); got.Verdict != ScanClean {
			t.Errorf("%d: %+v", g, got)
		}
	}
}

// The exit codes: 0 with an answer and 2 are answers; any other exit is not,
// and neither is a 0 that found nothing.
func TestScanGetentExits(t *testing.T) {
	line := []byte("g:x:100:\n")
	for name, c := range map[string]struct {
		out  []byte
		code int
		err  error
		want AdminScan
	}{
		"0 with the group":                      {line, 0, nil, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}},
		"2 with a group":                        {line, 2, nil, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}},
		"2 and nothing found":                   {nil, 2, nil, AdminScan{Verdict: ScanClean, Ranges: "100:5"}},
		"0 and nothing found":                   {nil, 0, nil, UndecidedScan(ScanReasonGetent)},
		"1":                                     {nil, 1, nil, UndecidedScan(ScanReasonGetent)},
		"1 with output":                         {line, 1, nil, UndecidedScan(ScanReasonGetent)},
		"3":                                     {nil, 3, nil, UndecidedScan(ScanReasonGetent)},
		"127":                                   {nil, 127, nil, UndecidedScan(ScanReasonGetent)},
		"255":                                   {nil, 255, nil, UndecidedScan(ScanReasonGetent)},
		"-1":                                    {nil, -1, nil, UndecidedScan(ScanReasonGetent)},
		"not started":                           {nil, 0, errGetentStart, UndecidedScan(ScanReasonNoGetent)},
		"another error":                         {nil, 0, errors.New("signal"), UndecidedScan(ScanReasonGetent)},
		"2 with a blank line":                   {[]byte("\n"), 2, nil, AdminScan{Verdict: ScanClean, Ranges: "100:5"}},
		"2 with a blank line, then a group":     {[]byte("\ng:x:100:\n"), 2, nil, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}},
		"0 with a blank line, then a group":     {[]byte(" \n\t\ng:x:100:\n"), 0, nil, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}},
		"2 with a group after many blank lines": {[]byte(strings.Repeat("\n", 50) + "g:x:100:"), 2, nil, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}},
		"0 with a blank line":                   {[]byte("\n"), 0, nil, UndecidedScan(ScanReasonGetent)},
		"a line that is no entry":               {[]byte("garbage\n"), 2, nil, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}},
	} {
		fx := newScanFx(t, "alice:100:5\n")
		fx.override = func(context.Context, int, []string) ([]byte, int, error) { return c.out, c.code, c.err }
		if got := fx.verdict(); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	// An exit other than 0 and 2 in a later batch counts too.
	fx := newScanFx(t, "alice:100:5000\n")
	fx.override = func(_ context.Context, n int, _ []string) ([]byte, int, error) {
		if n == 2 {
			return nil, 1, nil
		}
		return nil, 2, nil
	}
	if got := fx.verdict(); got != UndecidedScan(ScanReasonGetent) {
		t.Errorf("%+v", got)
	}
}

// A line with no gid still names the group and the batch's first range.
func TestScanOverlapDetailWithoutAGid(t *testing.T) {
	fx := newScanFx(t, "alice:100:5\n")
	fx.override = func(context.Context, int, []string) ([]byte, int, error) { return []byte("odd\x1b[0m\n"), 2, nil }
	if got := fx.verdict(); got.Verdict != ScanOverlap {
		t.Fatal(got)
	}
	if d := fx.sc.Detail(); !strings.HasPrefix(d, "range 100:5 holds gid 100, group ") || strings.ContainsAny(d, "\x1b\n") {
		t.Errorf("%q", d)
	}
}

// The two minutes are for the whole scan, not for each batch.
func TestScanTimeLimit(t *testing.T) {
	t.Run("a call that never ends", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		fx.sc.Limit = 50 * time.Millisecond
		fx.override = func(ctx context.Context, _ int, _ []string) ([]byte, int, error) {
			<-ctx.Done()
			return nil, 0, ctx.Err()
		}
		start := time.Now()
		if got := fx.verdict(); got != UndecidedScan(ScanReasonTimeout) {
			t.Errorf("%+v", got)
		}
		if time.Since(start) > 5*time.Second {
			t.Error("the limit did not end it")
		}
	})
	t.Run("many calls, each in time", func(t *testing.T) {
		fx := newScanFx(t, "alice:0:40960\n") // ten batches
		fx.sc.Limit = 100 * time.Millisecond
		fx.override = func(context.Context, int, []string) ([]byte, int, error) {
			time.Sleep(30 * time.Millisecond)
			return nil, 2, nil
		}
		if got := fx.verdict(); got != UndecidedScan(ScanReasonTimeout) {
			t.Errorf("%+v", got)
		}
		if len(fx.calls) >= 10 {
			t.Errorf("%d calls: the scan went on past its limit", len(fx.calls))
		}
	})
	t.Run("a call that answers as the time passes", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		fx.sc.Limit = 40 * time.Millisecond
		fx.override = func(context.Context, int, []string) ([]byte, int, error) {
			time.Sleep(80 * time.Millisecond)
			return nil, 2, nil // a clean answer, too late
		}
		if got := fx.verdict(); got != UndecidedScan(ScanReasonTimeout) {
			t.Errorf("%+v", got)
		}
	})
	t.Run("the caller's own context", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		a, b := fx.digests()
		if got := fx.sc.Verdict(ctx, a, b); got != UndecidedScan(ScanReasonCanceled) || len(fx.calls) != 0 {
			t.Errorf("%+v, %d calls", got, len(fx.calls))
		}
	})
	t.Run("cancelled during a call", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		ctx, cancel := context.WithCancel(context.Background())
		fx.override = func(c context.Context, _ int, _ []string) ([]byte, int, error) {
			cancel()
			<-c.Done()
			return nil, 0, c.Err()
		}
		a, b := fx.digests()
		if got := fx.sc.Verdict(ctx, a, b); got != UndecidedScan(ScanReasonCanceled) {
			t.Errorf("%+v", got)
		}
	})
	t.Run("the default is two minutes", func(t *testing.T) {
		if SubgidScanLimit != 2*time.Minute || GetentBatch != 4096 || GetentPath != "/usr/bin/getent" {
			t.Error("the spec's constants")
		}
	})
}

func TestScanFileProblems(t *testing.T) {
	t.Run("a file that can't be read", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		os.Remove(fx.path("subgid"))
		if err := os.Mkdir(fx.path("subgid"), 0o755); err != nil { // a folder reads with an error
			t.Fatal(err)
		}
		if got := fx.sc.Verdict(context.Background(), hexD, hexD); got != UndecidedScan(ScanReasonUnread) || len(fx.calls) != 0 {
			t.Errorf("%+v", got)
		}
	})
	t.Run("a file that is too large", func(t *testing.T) {
		fx := newScanFx(t, "")
		fx.write("subgid", "# "+strings.Repeat("x", MaxSubgid)+"\n")
		if got := fx.sc.Verdict(context.Background(), hexD, hexD); got != UndecidedScan(ScanReasonUnread) {
			t.Errorf("%+v", got)
		}
	})
	t.Run("a file with no read permission", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads it")
		}
		fx := newScanFx(t, "alice:100:5\n")
		os.Chmod(fx.path("subgid"), 0)
		if got := fx.sc.Verdict(context.Background(), hexD, hexD); got != UndecidedScan(ScanReasonUnread) || len(fx.calls) != 0 {
			t.Errorf("%+v", got)
		}
	})
	t.Run("no account file", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		os.Remove(fx.path("passwd"))
		if got := fx.sc.Verdict(context.Background(), hexD, hexD); got != UndecidedScan(ScanReasonUnread) {
			t.Errorf("%+v", got)
		}
	})
	t.Run("an account file that does not parse", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		fx.write("passwd", "alice:x:one\n")
		if got := fx.sc.Verdict(context.Background(), hexD, hexD); got != UndecidedScan(ScanReasonUnread) {
			t.Errorf("%+v", got)
		}
	})
	t.Run("a member the account file lacks", func(t *testing.T) {
		fx := newScanFx(t, "alice:100:5\n")
		fx.sc.UID = 4242
		if got := fx.sc.Verdict(context.Background(), hexD, hexD); got != UndecidedScan(ScanReasonUnread) {
			t.Errorf("%+v", got)
		}
	})
	t.Run("an account file is not needed for no line", func(t *testing.T) {
		fx := newScanFx(t, "# none\n")
		os.Remove(fx.path("passwd"))
		if got := fx.verdict(); got.Verdict != ScanClean {
			t.Errorf("%+v", got)
		}
	})
	for name, line := range map[string]string{
		"a leading zero": "alice:0100:5", "a sign": "alice:+100:5", "four fields": "alice:100:5:1",
		"spaces": "alice:100: 5", "by uid, bad": "1000:1:x",
	} {
		fx := newScanFx(t, "bob:1:1\n"+line+"\n")
		if got := fx.verdict(); got != UndecidedScan(ScanReasonSyntax) || len(fx.calls) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// The allowlist is over the whole file: another member's bad line, a
	// count of 0, a missing final newline and a long line are "could not
	// check", and no getent is run.
	for name, file := range map[string]string{
		"another's bad line":      "bob:+1:x:y\nalice:100:5\n",
		"a count of 0":            "alice:0:0\n",
		"no final newline":        "alice:100:5",
		"a line of 1024 bytes":    "# " + strings.Repeat("x", 1021) + "\nalice:100:5\n",
		"a spaced uid":            " 1000:100:5\n",
		"a uid with a leading 0":  "01000:100:5\n",
		"a comment after a space": " #x\nalice:100:5\n",
	} {
		fx := newScanFx(t, file)
		if got := fx.verdict(); got != UndecidedScan(ScanReasonSyntax) || len(fx.calls) != 0 {
			t.Errorf("%s: %+v, %d calls", name, got, len(fx.calls))
		}
	}
}

// The scan is of the bytes of /etc/subgid it digested: a change during the
// scan (even one put back) cannot make the verdict about other ranges, and the
// recorded ranges are those bytes'. nsswitch.conf is read by getent itself, so
// a change of it during the scan leaves a clean answer undecided; an overlap
// stands.
func TestScanDigestsChangeDuringTheScan(t *testing.T) {
	change := func(fx *scanFx, file string) func(int) {
		return func(int) {
			b, _ := os.ReadFile(fx.path(file))
			fx.write(file, string(b)+"# changed\n")
		}
	}
	fx := newScanFx(t, "alice:100:5\n")
	fx.hook = change(fx, "nsswitch.conf")
	if got := fx.verdict(); got != UndecidedScan(ScanReasonChanged) {
		t.Errorf("nsswitch: %+v", got)
	}
	fx = newScanFx(t, "alice:100:5\n")
	fx.resolved[102] = "g"
	fx.hook = change(fx, "nsswitch.conf")
	if got := fx.verdict(); got.Verdict != ScanOverlap {
		t.Errorf("nsswitch, overlap lost: %+v", got)
	}
	// /etc/subgid changed during the scan, even A to B to A: the verdict is
	// of the bytes its digest was made from, with those ranges recorded.
	fx = newScanFx(t, "alice:100:5\n")
	fx.hook = func(int) {
		fx.write("subgid", "alice:100:5\nalice:900:5\n")
		fx.write("subgid", "alice:100:5\n")
	}
	if got := fx.verdict(); got != (AdminScan{Verdict: ScanClean, Ranges: "100:5"}) {
		t.Errorf("A to B to A: %+v", got)
	}
	fx = newScanFx(t, "alice:100:5\n")
	a, b := fx.digests()
	fx.hook = func(int) { fx.write("subgid", "alice:900:5\n") }
	got := fx.sc.Verdict(context.Background(), a, b)
	if got != (AdminScan{Verdict: ScanClean, Ranges: "100:5"}) {
		t.Errorf("subgid changed during the scan: %+v", got)
	}
	// Changed between the caller's digest and the scan's read: undecided.
	fx = newScanFx(t, "alice:100:5\n")
	a, b = fx.digests()
	fx.write("subgid", "alice:900:5\n")
	if got := fx.sc.Verdict(context.Background(), a, b); got != UndecidedScan(ScanReasonChanged) || len(fx.calls) != 0 {
		t.Errorf("subgid changed before the scan: %+v", got)
	}
	// A file that goes away, or becomes a folder, is a change too.
	fx = newScanFx(t, "alice:100:5\n")
	fx.hook = func(int) { os.Remove(fx.path("nsswitch.conf")); os.Mkdir(fx.path("nsswitch.conf"), 0o755) }
	if got := fx.verdict(); got != UndecidedScan(ScanReasonChanged) {
		t.Errorf("%+v", got)
	}
}

func TestScanWithoutDigests(t *testing.T) {
	fx := newScanFx(t, "alice:100:5\n")
	for _, d := range [][2]string{{"", hexD}, {hexD, ""}, {"", ""}} {
		fx = newScanFx(t, "alice:100:5\n")
		if got := fx.sc.Verdict(context.Background(), d[0], d[1]); got != UndecidedScan(ScanReasonNoDigest) || len(fx.calls) != 0 {
			t.Errorf("%v: %+v", d, got)
		}
	}
}

// The oneshot's two checks share one scan: the second asks nothing, gives the
// same answer for the same digests and "changed" for others.
func TestScanRunsOnce(t *testing.T) {
	fx := newScanFx(t, "alice:100:5\n")
	fx.resolved[101] = "g"
	a, b := fx.digests()
	first := fx.sc.Verdict(context.Background(), a, b)
	n := len(fx.calls)
	second := fx.sc.Verdict(context.Background(), a, b)
	if first.Verdict != ScanOverlap || second != first || len(fx.calls) != n || n != 1 {
		t.Errorf("%+v %+v %d %d", first, second, n, len(fx.calls))
	}
	if got := fx.sc.Verdict(context.Background(), "x"+a[1:], b); got != UndecidedScan(ScanReasonChanged) {
		t.Errorf("%+v", got)
	}
	if got := fx.sc.Verdict(context.Background(), a, "x"+b[1:]); got != UndecidedScan(ScanReasonChanged) {
		t.Errorf("%+v", got)
	}
	if len(fx.calls) != n {
		t.Error("a later call scanned again")
	}
}

// The production runner, with stubs for getent: the exits, a missing program,
// a program that sleeps past the limit, and the environment it is given.
func TestRunGetentStubs(t *testing.T) {
	dir := t.TempDir()
	stub := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := func(d time.Duration) context.Context {
		c, cancel := context.WithTimeout(context.Background(), d)
		t.Cleanup(cancel)
		return c
	}
	for name, c := range map[string]struct {
		body string
		out  string
		code int
	}{
		"0":     {`echo "g:x:5:"; exit 0`, "g:x:5:\n", 0},
		"2":     {`exit 2`, "", 2},
		"1":     {`exit 1`, "", 1},
		"3":     {`exit 3`, "", 3},
		"keys":  {`echo "$@"; exit 2`, "group 7 8\n", 2},
		"env":   {`echo "$LC_ALL $PATH ${HOME:-nohome} ${LD_PRELOAD:-nopreload} ${VETTID_X:-nox}"; exit 2`, "C /usr/bin:/bin nohome nopreload nox\n", 2},
		"stdin": {`if read x; then echo data; else echo none; fi; exit 2`, "none\n", 2},
	} {
		t.Setenv("HOME", "/home/x")
		t.Setenv("LD_PRELOAD", "/x.so")
		t.Setenv("VETTID_X", "1")
		p := stub(name, c.body)
		out, code, err := RunGetent(p)(ctx(10*time.Second), []string{"group", "7", "8"})
		if err != nil || code != c.code || string(out) != c.out {
			t.Errorf("%s: %q %d %v", name, out, code, err)
		}
	}
	if _, _, err := RunGetent(filepath.Join(dir, "missing"))(ctx(10*time.Second), nil); !errors.Is(err, errGetentStart) {
		t.Errorf("missing: %v", err)
	}
	if _, _, err := RunGetent(dir)(ctx(10*time.Second), nil); !errors.Is(err, errGetentStart) {
		t.Errorf("a folder: %v", err)
	}
	// A program that sleeps (with a child that holds its pipes) ends with the
	// limit, and its group with it.
	pidFile := filepath.Join(dir, "child.pid")
	slow := stub("slow", "sleep 30 &\necho $! > "+pidFile+"\nsleep 30")
	start := time.Now()
	_, _, err := RunGetent(slow)(ctx(500*time.Millisecond), []string{"group", "1"})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Errorf("slow: %v after %v", err, time.Since(start))
	}
	// The child it started is gone with the group: a signal 0 to it finds no
	// process, or one that has ended and waits to be reaped (a zombie, where
	// nothing reaps the orphans), after a short wait.
	pb, perr := os.ReadFile(pidFile)
	pid, aerr := strconv.Atoi(strings.TrimSpace(string(pb)))
	if perr != nil || aerr != nil || pid <= 1 {
		t.Fatalf("the stub did not write its child's pid: %q %v %v", pb, perr, aerr)
	}
	ended := func() bool {
		if syscall.Kill(pid, 0) == syscall.ESRCH {
			return true
		}
		st, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return os.IsNotExist(err)
		}
		// The state follows the last ')' of the command name.
		i := strings.LastIndexByte(string(st), ')')
		return i >= 0 && i+2 < len(st) && st[i+2] == 'Z'
	}
	gone := false
	for i := 0; i < 50 && !gone; i++ {
		gone = ended()
		if !gone {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !gone {
		syscall.Kill(pid, syscall.SIGKILL)
		t.Errorf("the child %d of a timed-out getent is still there", pid)
	}
	// A program killed by a signal is no exit code.
	sig := stub("sig", "kill -9 $$")
	if _, _, err := RunGetent(sig)(ctx(10*time.Second), []string{"group", "1"}); err == nil {
		t.Error("a killed program gave an exit")
	}
	// Output past the bound is cut and the program still ends.
	big := stub("big", "head -c 3000000 /dev/zero | tr '\\0' 'a'; echo; exit 2")
	out, code, err := RunGetent(big)(ctx(10*time.Second), []string{"group", "1"})
	if err != nil || code != 2 || len(out) != maxGetentOut {
		t.Errorf("big: %d %d %v", len(out), code, err)
	}
}

// The scanner end to end with stub programs at the fixed-path position: the
// spec's rows for getent that exits 1, is missing, sleeps, and finds a group.
func TestScanWithStubPrograms(t *testing.T) {
	for name, c := range map[string]struct {
		body    string // "" for a missing program
		limit   time.Duration
		want    AdminScan
		overlap bool
	}{
		"exits 1":    {"exit 1", 0, UndecidedScan(ScanReasonGetent), false},
		"missing":    {"", 0, UndecidedScan(ScanReasonNoGetent), false},
		"sleeps":     {"sleep 30", 300 * time.Millisecond, UndecidedScan(ScanReasonTimeout), false},
		"finds":      {`echo "found:x:102:"; exit 2`, 0, AdminScan{Verdict: ScanOverlap, Reason: ScanReasonOverlap}, true},
		"finds none": {"exit 2", 0, AdminScan{Verdict: ScanClean, Ranges: "100:5"}, false},
	} {
		fx := newScanFx(t, "alice:100:5\n")
		prog := filepath.Join(fx.dir, "getent")
		if c.body != "" {
			os.WriteFile(prog, []byte("#!/bin/sh\n"+c.body+"\n"), 0o755)
		}
		fx.sc.Getent = RunGetent(prog)
		fx.sc.Limit = c.limit
		if got := fx.verdict(); got != c.want {
			t.Errorf("%s: %+v", name, got)
		}
		if c.overlap && fx.sc.Detail() != "range 100:5 holds gid 102, group found" {
			t.Errorf("%s: %q", name, fx.sc.Detail())
		}
	}
}

// The scan records the merged ranges it covered.
func TestScanRecordsTheRanges(t *testing.T) {
	fx := newScanFx(t, "alice:200:5\nalice:100:10\nalice:105:10\nbob:7000:3\n1000:900:1\n")
	if got := fx.verdict(); got != (AdminScan{Verdict: ScanClean, Ranges: "100:15,200:5,900:1"}) {
		t.Errorf("%+v", got)
	}
	fx = newScanFx(t, "alice:100:5\n")
	fx.resolved[101] = "g"
	if got := fx.verdict(); got.Ranges != "" || got.Verdict != ScanOverlap {
		t.Errorf("%+v", got)
	}
	fx = newScanFx(t, "")
	if got := fx.verdict(); got != (AdminScan{Verdict: ScanClean}) {
		t.Errorf("%+v", got)
	}
}

// What /etc/passwd says is under no digest, so the recorded ranges are what
// bind the helper: an alias added with the member's uid brings in a range the
// scan never saw (both digests unchanged), and another uid is another set.
func TestAcceptedRangesAreTheScannedOnes(t *testing.T) {
	fx := newScanFx(t, "alice:100:5\nextra:900:5\n1001:500:5\n")
	a, b := fx.digests()
	rec := AdminPolicy{Subgid: a, Nsswitch: b, Scan: fx.sc.Verdict(context.Background(), a, b)}
	if rec.Scan != (AdminScan{Verdict: ScanClean, Ranges: "100:5"}) {
		t.Fatalf("%+v", rec.Scan)
	}
	decide := func(uid uint32) (SubgidAccept, string) {
		st, err := LoadSubgid(fx.path("subgid"), fx.path("passwd"), uid)
		if err != nil {
			t.Fatal(err)
		}
		if st.Sum != a {
			t.Fatal("the digest of the read is not the file's")
		}
		acc, code, _ := DecideSubgid(rec, st.Sum, b, st.Ranges, nil)
		return acc, code
	}
	if acc, code := decide(1000); code != "" || !acc.Has(102) || acc.Has(900) {
		t.Errorf("as scanned: %v %q", acc, code)
	}
	// An alias with the member's uid, added after the scan (usermod -o).
	fx.write("passwd", fxPasswd+"extra:x:1000:1000:e:/home/e:/bin/sh\n")
	if acc, code := decide(1000); code != SubgidNotChecked || acc != nil {
		t.Errorf("an alias added: %v %q", acc, code)
	}
	// The member's uid is another account's now: other lines count.
	fx.write("passwd", fxPasswd)
	if acc, code := decide(1001); code != SubgidNotChecked || acc != nil {
		t.Errorf("a uid change: %v %q", acc, code)
	}
	// An alias removed again: a subset of the scanned ranges passes.
	fx.write("passwd", "root:x:0:0:r:/root:/bin/sh\nalice:x:1000:1000:a:/home/alice:/bin/sh\nextra:x:2000:1000:e:/home/e:/bin/sh\n")
	if acc, code := decide(1000); code != "" || !acc.Has(100) {
		t.Errorf("as scanned again: %v %q", acc, code)
	}
	// A subset: the member's line is gone from /etc/subgid, so the digest
	// changes and nothing is accepted until the next scan.
	fx.write("subgid", "extra:900:5\n")
	st, _ := LoadSubgid(fx.path("subgid"), fx.path("passwd"), 1000)
	if _, code, _ := DecideSubgid(rec, st.Sum, b, st.Ranges, nil); code != SubgidNotChecked {
		t.Errorf("%q", code)
	}
}

// LoadSubgid digests the bytes it parses: the same digest as FileSum for the
// same file, a file that is not there is no range, and a link is followed as
// the digest follows it.
func TestLoadSubgid(t *testing.T) {
	fx := newScanFx(t, "alice:100:5\n")
	st, err := LoadSubgid(fx.path("subgid"), fx.path("passwd"), 1000)
	want, _ := fx.digests()
	if err != nil || st.Sum != want || len(st.Ranges) != 1 {
		t.Fatalf("%+v %v", st, err)
	}
	os.Remove(fx.path("subgid"))
	st, err = LoadSubgid(fx.path("subgid"), fx.path("passwd"), 1000)
	if err != nil || st.Sum != absentDigest || st.Ranges != nil {
		t.Errorf("absent: %+v %v", st, err)
	}
	fx.write("real", "alice:300:2\n")
	if err := os.Symlink("real", fx.path("subgid")); err != nil {
		t.Fatal(err)
	}
	st, err = LoadSubgid(fx.path("subgid"), fx.path("passwd"), 1000)
	sum, _ := FileSum(fx.path("subgid"), testBootNow(), int64(time.Second))
	if err != nil || st.Sum != sum || FormatRanges(st.Ranges) != "300:2" {
		t.Errorf("link: %+v %v", st, err)
	}
	os.Remove(fx.path("subgid"))
	os.Symlink("nowhere", fx.path("subgid"))
	if st, err = LoadSubgid(fx.path("subgid"), fx.path("passwd"), 1000); err != nil || st.Ranges != nil {
		t.Errorf("dangling link: %+v %v", st, err)
	}
	os.Remove(fx.path("subgid"))
	fx.write("subgid", "# "+strings.Repeat("x", MaxSubgid)+"\n")
	if _, err = LoadSubgid(fx.path("subgid"), fx.path("passwd"), 1000); err == nil {
		t.Error("a file over the bound")
	}
}

// The detail names the first line that holds anything, however many follow.
func TestScanOverlapDetailIsTheFirstNonBlankLine(t *testing.T) {
	fx := newScanFx(t, "alice:100:5\n")
	fx.override = func(context.Context, int, []string) ([]byte, int, error) {
		return []byte("\n \nfirst:x:101:\nsecond:x:103:\n"), 2, nil
	}
	if got := fx.verdict(); got.Verdict != ScanOverlap {
		t.Fatal(got)
	}
	if d := fx.sc.Detail(); d != "range 100:5 holds gid 101, group first" {
		t.Errorf("%q", d)
	}
}

// Any byte on getent's standard error is no answer: glibc prints nothing to
// stdout for a group it can't print and says so on stderr with the exit of
// "not found" (measured: "g:x:1005:a:b" in a range gave a clean scan).
func TestRunGetentStderrIsNoAnswer(t *testing.T) {
	dir := t.TempDir()
	stub := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, body := range map[string]string{
		"exit 2 with a message": `echo "cannot print" >&2; exit 2`,
		"exit 0 with a message": `echo "g:x:5:"; echo w >&2; exit 0`,
		"exit 2 with one byte":  `printf x >&2; exit 2`,
		"exit 1 with a message": `echo w >&2; exit 1`,
		"a message of 100 KiB":  `head -c 102400 /dev/zero | tr '\0' 'e' >&2; exit 2`,
		"a newline only":        `echo >&2; exit 2`,
	} {
		_, _, err := RunGetent(stub(strings.ReplaceAll(name, " ", "_"), body))(context.Background(), []string{"group", "5"})
		if !errors.Is(err, errGetentStderr) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A quiet exit 2 is still "not found".
	if _, code, err := RunGetent(stub("quiet", "exit 2"))(context.Background(), []string{"group", "5"}); err != nil || code != 2 {
		t.Errorf("%d %v", code, err)
	}
	// Through the scan: undecided, never clean, with the stub as getent.
	for name, body := range map[string]string{
		"exit 2 with a message": `echo "cannot print" >&2; exit 2`,
		"exit 0 with a message": `echo "g:x:100:" ; echo w >&2; exit 0`,
	} {
		fx := newScanFx(t, "alice:100:5\n")
		fx.sc.Getent = RunGetent(stub("scan_"+strings.ReplaceAll(name, " ", "_"), body))
		if got := fx.verdict(); got != UndecidedScan(ScanReasonGetent) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// And through a fake that reports it.
	fx := newScanFx(t, "alice:100:5\n")
	fx.override = func(context.Context, int, []string) ([]byte, int, error) { return nil, 0, errGetentStderr }
	if got := fx.verdict(); got != UndecidedScan(ScanReasonGetent) {
		t.Errorf("%+v", got)
	}
}
