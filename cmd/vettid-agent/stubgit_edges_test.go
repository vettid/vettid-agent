package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/mcp"
)

// countDials makes h's dial count its calls.
func countDials(h *stubHarness) *atomic.Int32 {
	var n atomic.Int32
	dial := h.g.dialFile
	h.g.dialFile = func(ctx context.Context) (io.ReadWriteCloser, error) {
		n.Add(1)
		return dial(ctx)
	}
	return &n
}

// TestStubPushAfterACanceledOne: a push canceled while its bundle was
// sent leaves no trace of its id: a later push with the same id is sent.
func TestStubPushAfterACanceledOne(t *testing.T) {
	h := newStubHarness(t)
	h.dials = make(chan struct{})
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("pack"), 0o600)
	h.run(t, context.Background(), gitCall("7", pushArgs(bundle)))
	h.run(t, context.Background(), `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`+"\n")
	h.g.wg.Wait() // the canceled upload ended, nothing sent
	h.toSvc.none(t, 50*time.Millisecond)
	h.run(t, context.Background(), gitCall("7", pushArgs(bundle)))
	h.dials <- struct{}{}
	if got := h.toSvc.next(t); !strings.Contains(got, `"bundle_ref"`) || !strings.Contains(got, `"id":7`) {
		t.Fatalf("the push after the canceled one: %s", got)
	}
	h.toClient.none(t, 50*time.Millisecond)
}

// TestStubBundleSize: an empty bundle and one over MaxBundle are refused
// before anything is sent (no channel opened).
func TestStubBundleSize(t *testing.T) {
	for name, tc := range map[string]struct {
		size      int64
		code, why string
	}{
		"empty":    {0, "bad_bundle", "empty"},
		"too big":  {filexfer.MaxBundle + 1, "too_large", "over 256 MiB"},
		"the most": {filexfer.MaxBundle, "", ""},
	} {
		h := newStubHarness(t)
		dials := countDials(h)
		p := filepath.Join(t.TempDir(), "b.bundle")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		// Truncate makes the size without writing it (a sparse or lazily
		// zeroed file).
		if err := f.Truncate(tc.size); err != nil {
			t.Fatal(err)
		}
		f.Close()
		if tc.code == "" {
			// The largest is taken as far as its size: its upload is
			// tried, and only the store's room may refuse it.
			if _, code, why := h.g.upload(context.Background(), p); code == "bad_bundle" || code == "too_large" || dials.Load() != 1 {
				t.Fatalf("%s: %s %s after %d dials", name, code, why, dials.Load())
			}
			continue
		}
		ref, code, why := h.g.upload(context.Background(), p)
		if ref != "" || code != tc.code || !strings.Contains(why, tc.why) || dials.Load() != 0 {
			t.Fatalf("%s: %q %q %q after %d dials", name, ref, code, why, dials.Load())
		}
	}
}

// TestStubWatchedOnce: a watched call's id is watched for its one
// answer: a later line with that id naming a bundle (a server's own
// message, or a reused id) passes as it is, with no download.
func TestStubWatchedOnce(t *testing.T) {
	h := newStubHarness(t)
	dials := countDials(h)
	h.run(t, context.Background(), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"leash.check_status","arguments":{"request_id":"r"}}}`+"\n")
	h.toSvc.next(t)
	plain := answerLine("3", mcp.GitAnswer{Op: "fetch", OK: false, Error: "unreachable"})
	named := answerLine("3", mcp.GitAnswer{Op: "fetch", OK: true, Tip: strings.Repeat("cd", 20), BundleRef: strings.Repeat("a", 32)})
	if err := h.g.fromService(context.Background(), strings.NewReader(plain+named)); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	h.g.wg.Wait()
	if got := h.toClient.next(t); got != plain {
		t.Fatalf("the answer: %q", got)
	}
	if got := h.toClient.next(t); got != named {
		t.Fatalf("a second line with the id: %q, want it as it is", got)
	}
	if dials.Load() != 0 {
		t.Fatalf("%d dials", dials.Load())
	}
}

// TestStubOnlyAFetchDownloads: a watched answer naming a bundle that is
// not a fetch's passes as it is, with no download.
func TestStubOnlyAFetchDownloads(t *testing.T) {
	h := newStubHarness(t)
	dials := countDials(h)
	h.run(t, context.Background(), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"leash.check_status","arguments":{"request_id":"r"}}}`+"\n")
	h.toSvc.next(t)
	in := answerLine("3", mcp.GitAnswer{Op: "push", OK: true, BundleRef: strings.Repeat("a", 32)})
	if err := h.g.fromService(context.Background(), strings.NewReader(in)); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	h.g.wg.Wait()
	if got := h.toClient.next(t); got != in {
		t.Fatalf("a push's answer: %q", got)
	}
	if dials.Load() != 0 {
		t.Fatalf("%d dials", dials.Load())
	}
}

// TestStubRefFormBeforeAnyFile: a reference not in its form is refused
// before any file is made or the channel opened: one naming a path out
// of the folder makes nothing there.
func TestStubRefFormBeforeAnyFile(t *testing.T) {
	h := newStubHarness(t)
	dials := countDials(h)
	if err := os.MkdirAll(h.g.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ref := `..` + string(filepath.Separator) + strings.Repeat("a", 29)
	a := h.g.download(context.Background(), mcp.GitAnswer{Op: "fetch", OK: true, Tip: strings.Repeat("ab", 20), BundleRef: ref})
	if a.OK || a.Error != "bundle_missing" || dials.Load() != 0 {
		t.Fatalf("%+v after %d dials", a, dials.Load())
	}
	if ents, _ := os.ReadDir(filepath.Dir(h.g.dir)); len(ents) != 1 {
		t.Fatalf("beside the folder: %v", ents)
	}
}

// TestStubTidyOnlyFiles: a folder named as a bundle is never removed.
func TestStubTidyOnlyFiles(t *testing.T) {
	dir := t.TempDir()
	g := newGitStub(nil, dir, io.Discard, io.Discard)
	p := filepath.Join(dir, strings.Repeat("a", 32)+".bundle")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	g.tidy(time.Now())
	if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
		t.Fatalf("the folder: %v", err)
	}
}

// A git_transfer call, as the service reads it (names matched ignoring
// case), with a member named as a known one but for case, at any level,
// is refused by the stub before any file is opened, and never sent; a
// line that isn't such a call as the service reads it passes.
func TestStubCaseVariantNames(t *testing.T) {
	h := newStubHarness(t)
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("x"), 0o600)
	args := pushArgs(bundle)
	dials := countDials(h)
	for name, line := range map[string]string{
		"Method":     strings.Replace(gitCall("1", args), `"method":`, `"Method":`, 1),
		"ID":         strings.Replace(gitCall("1", args), `"id":1`, `"id":1,"ID":1`, 1),
		"Name":       strings.Replace(gitCall("1", args), `"name":`, `"Name":`, 1),
		"Arguments":  strings.Replace(gitCall("1", args), `"arguments":`, `"Arguments":`, 1),
		"Bundle":     gitCall("1", strings.Replace(args, `"bundle":`, `"Bundle":`, 1)),
		"BUNDLE_REF": gitCall("1", strings.Replace(args, `"bundle":`+mustJSON(bundle), `"BUNDLE_REF":"00112233445566778899aabbccddeeff"`, 1)),
		"Op":         gitCall("1", strings.Replace(args, `"op":`, `"Op":`, 1)),
		// The two readings disagree: the stub's exact one says
		// git_transfer, a member read without regard to case says
		// something else, or the other way round.
		"Params after params":  strings.Replace(gitCall("1", args), "}}\n", `},"Params":{"name":"x"}}`+"\n", 1),
		"Name null after name": strings.Replace(gitCall("1", args), `"name":"leash.git_transfer"`, `"name":"leash.git_transfer","Name":null`, 1),
		"Method after method":  strings.Replace(gitCall("1", args), `"method":"tools/call"`, `"method":"tools/call","Method":"ping"`, 1),
		"name x, Name git":     strings.Replace(gitCall("1", args), `"name":"leash.git_transfer"`, `"name":"x","Name":"leash.git_transfer"`, 1),
	} {
		h.run(t, context.Background(), line)
		got := h.toClient.next(t)
		if !strings.Contains(got, `"id":1,`) || !strings.Contains(got, `\"code\":\"bad_request\"`) || !strings.Contains(got, "only by case") {
			t.Errorf("%s: %s", name, got)
		}
		h.toSvc.none(t, 50*time.Millisecond)
		if n := dials.Load(); n != 0 {
			t.Errorf("%s: %d dials", name, n)
		}
	}
	// Not a git call as the service reads it: passes byte for byte.
	ping := `{"jsonrpc":"2.0","id":2,"Method":"ping"}` + "\n"
	h.run(t, context.Background(), ping)
	if got := h.toSvc.next(t); got != ping {
		t.Fatalf("got %q; want the line passed", got)
	}
}

// A download whose bundle is there already with a second name (another
// download putting it in place, elsewhere than Windows) looks again: one
// that loses its second name within the looks is answered; one that
// keeps it is refused.
func TestStubDownloadLooksAgain(t *testing.T) {
	for _, drops := range []bool{true, false} {
		h := newStubHarness(t)
		body := []byte("a fetched bundle")
		a := h.fetchable(t, body)
		if err := os.MkdirAll(h.g.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		final := filepath.Join(h.g.dir, a.BundleRef+".bundle")
		other := final + ".0011223344556677.part"
		if err := os.WriteFile(other, body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(other, final); err != nil {
			t.Skipf("no hard links here: %v", err)
		}
		done := make(chan struct{})
		if drops {
			go func() {
				defer close(done)
				time.Sleep(3 * placeWait)
				os.Remove(other)
			}()
		} else {
			close(done)
		}
		got := h.g.download(context.Background(), a)
		<-done
		if drops && (!got.OK || got.Bundle != final) {
			t.Fatalf("the second name gone in time: %+v", got)
		}
		if !drops && got.Error != "bundle_missing" {
			t.Fatalf("a second name kept: %+v", got)
		}
	}
}

// Only a file with two names is looked at again: another file under the
// bundle's name, with one name, is answered at once.
func TestStubDownloadLooksOnlyAtTwoNames(t *testing.T) {
	h := newStubHarness(t)
	a := h.fetchable(t, []byte("a fetched bundle"))
	if err := os.MkdirAll(h.g.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	final := filepath.Join(h.g.dir, a.BundleRef+".bundle")
	if err := os.WriteFile(final, []byte("another file"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got := h.g.download(context.Background(), a)
	if got.Error != "bundle_missing" {
		t.Fatalf("another file: %+v", got)
	}
	if took := time.Since(start); took >= 2*placeWait {
		t.Fatalf("answered after %v; a file with one name is not looked at again", took)
	}
}
