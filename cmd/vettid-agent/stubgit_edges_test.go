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
			// The largest is taken as far as its size: only the store's
			// room may refuse it here.
			if _, code, why := h.g.upload(context.Background(), p); code == "bad_bundle" || code == "too_large" {
				t.Fatalf("%s: %s %s", name, code, why)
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
