//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/runslots"
)

// gitToolFixture is a link's runs with transfers: the run fixture's
// slots, the store, a stand-in vault and start.
type gitToolFixture struct {
	f     *runFixture
	s     *gitStandIn
	a     *fakeAsker
	tr    *toolRuns
	gits  toolGits
	store *filexfer.Store
	dir   string // the store's folder
	ctx   context.Context
}

func newGitTool(t *testing.T) *gitToolFixture {
	t.Helper()
	f := newRunFixture(t)
	s := useGitStandIn(t)
	origCheck := checkInstallation
	t.Cleanup(func() { checkInstallation = origCheck })
	checkInstallation = func(context.Context, string) error { return nil }
	dir := t.TempDir()
	store, err := filexfer.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeAsker{}
	tr := newTestToolRuns(&fakeSlotOps{}, a)
	tr.files, tr.reserveGit, tr.keepFor = store, f.ss.reserveGit, time.Hour
	tr.h = f.h
	tr.resolve = func(argv0 string, _ []string, _ string) (string, error) {
		if argv0 != "git" {
			t.Errorf("resolved %q", argv0)
		}
		return f.prog, nil
	}
	t.Cleanup(tr.Close)
	return &gitToolFixture{f: f, s: s, a: a, tr: tr, gits: toolGits{tr}, store: store, dir: dir, ctx: withCaller(context.Background(), testMemberSID)}
}

func (x *gitToolFixture) upload(t *testing.T, b []byte) string {
	t.Helper()
	ref, err := x.store.Receive(testMemberSID, int64(len(b)), sha256.Sum256(b), bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func (x *gitToolFixture) slotsFree() bool {
	for _, st := range x.f.ss.slots.Status() {
		if st.State != runslots.Free {
			return false
		}
	}
	return true
}

// storeFiles is how many files the store's folder holds.
func (x *gitToolFixture) storeFiles(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir(x.dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

func gitPushCall(ref string) mcp.GitCall {
	return mcp.GitCall{ItemID: testRunItem, FieldID: "pw", Op: "push", URL: "https://github.com/acme/site.git", Branch: "main",
		ID: strings.Repeat("ab", 20), BundleRef: ref, Seconds: 60}
}

func gitValueAnswer(a *fakeAsker, op string) func(context.Context) (*request.Outcome, error) {
	return func(context.Context) (*request.Outcome, error) {
		a.value = []byte("S3cret")
		return &request.Outcome{RequestID: testRunID, Result: &request.Result{Op: request.OpRun, Run: &request.RunValue{
			ItemID: testRunItem, FieldID: "pw", Value: a.value,
			Git: &request.RunGitAnswer{Op: op, URL: "https://github.com/acme/site.git", Branch: "main", User: "x-access-token"}}}}, nil
	}
}

// Before the vault is asked: no caller, git's installation refused
// (git_not_protected) and a bundle that is not there (bundle_not_sent)
// each send nothing, take no slot and leave nothing kept.
func TestGitToolRefusedBeforeTheVault(t *testing.T) {
	x := newGitTool(t)
	if _, err := x.gits.Transfer(context.Background(), gitPushCall(x.upload(t, []byte("b")))); err == nil {
		t.Error("no caller: answered")
	}
	checkInstallation = func(context.Context, string) error { return errTestNotProtected }
	o, err := x.gits.Transfer(x.ctx, gitPushCall(x.upload(t, []byte("b"))))
	if err != nil || o.Answer == nil || o.Answer.Error != "git_not_protected" || o.Answer.Reason != TextGitNotProtected {
		t.Fatalf("installation: %+v %v", o, err)
	}
	checkInstallation = func(context.Context, string) error { return nil }
	o, err = x.gits.Transfer(x.ctx, gitPushCall(strings.Repeat("0", 32)))
	if err != nil || o.Answer == nil || o.Answer.Error != "bundle_not_sent" {
		t.Fatalf("no bundle: %+v %v", o, err)
	}
	// Another member's upload is not this caller's.
	ref, _ := x.store.Receive("S-1-5-21-9", 1, sha256.Sum256([]byte("b")), bytes.NewReader([]byte("b")))
	if o, _ := x.gits.Transfer(x.ctx, gitPushCall(ref)); o == nil || o.Answer == nil || o.Answer.Error != "bundle_not_sent" {
		t.Fatalf("another's bundle: %+v", o)
	}
	if len(x.a.got) != 0 || len(x.s.specs) != 0 || !x.slotsFree() || x.tr.Kept() != 0 {
		t.Fatalf("asked %d, started %d, slots free %v, kept %d", len(x.a.got), len(x.s.specs), x.slotsFree(), x.tr.Kept())
	}
}

var errTestNotProtected = &request.Error{Code: "git_not_protected"}

// item.run is sent with git and git's own path, hash and argv; an
// answer within the call reaches the caller (here, the stand-in's
// output is no bundle's, so the push is refused bad_bundle), the value
// is wiped, the slot freed, the bundle released and nothing stays kept.
func TestGitToolAnsweredInTheCall(t *testing.T) {
	x := newGitTool(t)
	x.a.answer = gitValueAnswer(x.a, "push")
	ref := x.upload(t, []byte("# v2 git bundle\n"+strings.Repeat("ab", 20)+" refs/heads/main\n\nPACK"))
	o, err := x.gits.Transfer(x.ctx, gitPushCall(ref))
	if err != nil || o == nil || o.Answer == nil || o.Answer.Op != "push" {
		t.Fatalf("%+v %v", o, err)
	}
	g := x.a.got[0]
	if g.Git == nil || *g.Git != (request.RunGit{Op: "push", URL: "https://github.com/acme/site.git", Branch: "main"}) ||
		len(g.Argv) != 1 || g.Argv[0] != g.Program || g.How != request.HowEnv || g.Name != "" || g.Cwd != "" || len(g.Env) != 0 {
		t.Fatalf("sent %+v", g)
	}
	if !zeroed(x.a.value) {
		t.Error("the value was not wiped")
	}
	if !x.slotsFree() || x.tr.Kept() != 0 {
		t.Fatalf("slots free %v, kept %d", x.slotsFree(), x.tr.Kept())
	}
	if n := x.storeFiles(t); n != 0 {
		t.Errorf("the bundle is still there: %d files", n)
	}
}

// A transfer the vault refers is answered pending with the transfer's
// text and kept: a run's check does not know it, a transfer's does. A
// denial releases its slot and its bundle, and is its answer.
func TestGitToolReferred(t *testing.T) {
	x := newGitTool(t)
	x.a.answer = pendingAnswer(x.a, false)
	ref := x.upload(t, []byte("b"))
	o, err := x.gits.Transfer(x.ctx, gitPushCall(ref))
	if err != nil || o == nil || o.Pending == nil || o.Pending.Text != TextGitPending || !o.Pending.Waiting {
		t.Fatalf("%+v %v", o, err)
	}
	if x.tr.Kept() != 1 || x.slotsFree() {
		t.Fatalf("kept %d, slots free %v", x.tr.Kept(), x.slotsFree())
	}
	if _, known, _ := x.tr.Status(x.ctx, testRunID); known {
		t.Error("a run's check knows the transfer")
	}
	if so, known, err := x.gits.Status(x.ctx, testRunID); !known || err != nil || so.Pending == nil || so.Pending.Text != TextGitPending {
		t.Fatalf("status: %+v %v %v", so, known, err)
	}
	r := x.tr.lookup(x.ctx, testRunID, keptGitTransfer)
	r.late(testRunID, nil, &request.Error{Code: "denied", Text: request.TextDenied})
	if !x.slotsFree() {
		t.Error("the slot was not freed")
	}
	if n := x.storeFiles(t); n != 0 {
		t.Errorf("the bundle is still there: %d files", n)
	}
	if _, _, err := x.gits.Status(x.ctx, testRunID); err == nil {
		t.Error("the denial is not the answer")
	}
}

// Transfers are not offered until they are switched on.
func TestGitToolOff(t *testing.T) {
	tr := newTestToolRuns(&fakeSlotOps{}, &fakeAsker{})
	if gitTransfersOn || tr.Gits() != nil || gitsOf(tr) != nil {
		t.Fatal("transfers are offered")
	}
}

// No free slot: the transfer is refused before the vault is asked, and
// the uploaded bundle is released.
func TestGitToolNoSlot(t *testing.T) {
	x := newGitTool(t)
	var leases []*runslots.Lease
	for range 2 {
		l, err := x.f.ss.slots.Take(false)
		if err != nil {
			t.Fatal(err)
		}
		leases = append(leases, l)
	}
	defer func() {
		for _, l := range leases {
			l.Done(nil, nil)
		}
	}()
	ref := x.upload(t, []byte("b"))
	if _, err := x.gits.Transfer(x.ctx, gitPushCall(ref)); err == nil {
		t.Fatal("started with no free slot")
	}
	if len(x.a.got) != 0 {
		t.Error("the vault was asked")
	}
	if n := x.storeFiles(t); n != 0 {
		t.Errorf("the bundle was not released: %d files", n)
	}
}

// A kept answer names a fetched bundle; a copy of it holds nothing:
// forgetting the copy leaves the file, forgetting the kept one deletes it.
func TestGitKeptAnswerCopy(t *testing.T) {
	store, err := filexfer.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := []byte("fetched")
	ref, err := store.OfferFile(context.Background(), testMemberSID, bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	kept := &gitKeptAnswer{a: mcp.GitAnswer{Op: "fetch", OK: true, BundleRef: ref}, store: store}
	c := kept.copy()
	if !kept.holds() || c.holds() {
		t.Fatalf("holds: kept %v, copy %v", kept.holds(), c.holds())
	}
	c.forget()
	d, err := store.Send(ref, testMemberSID)
	if err != nil {
		t.Fatalf("forgetting the copy removed the file: %v", err)
	}
	d.Close()
	ref2, _ := store.OfferFile(context.Background(), testMemberSID, bytes.NewReader(b), int64(len(b)))
	kept2 := &gitKeptAnswer{a: mcp.GitAnswer{BundleRef: ref2}, store: store}
	kept2.forget()
	if _, err := store.Send(ref2, testMemberSID); err == nil {
		t.Error("forgetting the kept answer left the file")
	}
}

// The link closes (a lost pairing among others) between two commands
// of a transfer: the command under way is the last; no further one
// starts (the lease checks the link as each command starts, whenever
// the close reaches the transfer's context), the slot is freed and
// nothing stays kept.
func TestGitToolLinkClosesBetweenCommands(t *testing.T) {
	x := newGitTool(t)
	x.a.answer = gitValueAnswer(x.a, "fetch")
	// ls-remote's answer names the branch, so the fetch goes on to its
	// next command (init).
	x.s.stdout = strings.Repeat("a", 40) + "\trefs/heads/main\n"
	orig := gitStarter
	t.Cleanup(func() { gitStarter = orig })
	starts := 0
	gitStarter = func(g *gitLease) gittransfer.Starter {
		return func(ctx context.Context, c gittransfer.Command) (gittransfer.Process, error) {
			p, err := g.Start(ctx, c)
			if starts++; starts == 1 {
				x.tr.Close()
			}
			return p, err
		}
	}
	c := gitPushCall("")
	c.Op, c.BundleRef = "fetch", ""
	o, err := x.gits.Transfer(x.ctx, c)
	if o != nil && o.Answer != nil && o.Answer.OK {
		t.Fatalf("a transfer ended by the link's close answered ok: %+v", o.Answer)
	}
	t.Logf("the call's answer: %+v, %v", o, err)
	// The call ends with the link; the transfer ends in the background.
	for end := time.Now().Add(10 * time.Second); !x.slotsFree(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the slot was not freed")
		}
	}
	// The transfer may try its next command before the close reaches
	// its context; the lease refuses to start it.
	if starts > 2 || len(x.s.specs) != 1 {
		t.Fatalf("%d commands tried, %d started; want only the one under way at the close started", starts, len(x.s.specs))
	}
	if x.tr.Kept() != 0 {
		t.Fatalf("kept %d", x.tr.Kept())
	}
	if !zeroed(x.a.value) {
		t.Error("the value was not wiped")
	}
}

// A push refused before it takes its bundle (here, git's installation)
// drops the bundle at once, not at its TTL.
func TestGitToolRefusalDiscards(t *testing.T) {
	x := newGitTool(t)
	checkInstallation = func(context.Context, string) error { return errTestNotProtected }
	x.upload(t, []byte("b"))
	ref := x.upload(t, []byte("c"))
	if _, err := x.gits.Transfer(x.ctx, gitPushCall(ref)); err != nil {
		t.Fatal(err)
	}
	if n := x.storeFiles(t); n != 1 {
		t.Fatalf("%d files; want only the other upload", n)
	}
}

// Discard (a push the MCP layer refused before Transfer) drops only an
// upload of this caller's: not another caller's, not one without a
// caller, and not one already taken.
func TestGitToolDiscard(t *testing.T) {
	x := newGitTool(t)
	ref := x.upload(t, []byte("b"))
	x.gits.Discard(context.Background(), ref)
	x.gits.Discard(withCaller(context.Background(), "S-1-5-21-9"), ref)
	if n := x.storeFiles(t); n != 1 {
		t.Fatalf("%d files after another caller's discard; want 1", n)
	}
	taken := x.upload(t, []byte("c"))
	tk, err := x.store.Take(taken, testMemberSID)
	if err != nil {
		t.Fatal(err)
	}
	defer tk.Release()
	x.gits.Discard(x.ctx, taken)
	if n := x.storeFiles(t); n != 2 {
		t.Fatalf("%d files after discarding a taken upload; want 2", n)
	}
	x.gits.Discard(x.ctx, ref)
	if n := x.storeFiles(t); n != 1 {
		t.Fatalf("%d files after the caller's discard; want 1", n)
	}
}

// A referred transfer on a link that closed while the vault was asked
// answers stopped, never pending: nothing is kept to start it.
func TestGitToolKeepOnClosedLink(t *testing.T) {
	x := newGitTool(t)
	x.a.answer = func(context.Context) (*request.Outcome, error) {
		x.tr.Close()
		return &request.Outcome{Pending: true, RequestID: testRunID, Waiting: true, Text: "t"}, nil
	}
	o, err := x.gits.Transfer(x.ctx, gitPushCall(x.upload(t, []byte("b"))))
	if !errors.Is(err, request.ErrStopped) || o != nil {
		t.Fatalf("%+v %v; want stopped", o, err)
	}
	if !x.slotsFree() || x.tr.Kept() != 0 || x.storeFiles(t) != 0 {
		t.Fatalf("slots free %v, kept %d, files %d", x.slotsFree(), x.tr.Kept(), x.storeFiles(t))
	}
}
