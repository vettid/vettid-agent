package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/mcp"
)

// lines collects whole writes, one per line.
type lines struct {
	mu sync.Mutex
	ch chan string
}

func newLines() *lines { return &lines{ch: make(chan string, 100)} }

func (l *lines) Write(p []byte) (int, error) {
	l.ch <- string(p)
	return len(p), nil
}

func (l *lines) next(t *testing.T) string {
	t.Helper()
	select {
	case s := <-l.ch:
		return s
	case <-time.After(10 * time.Second):
		t.Fatal("no line came")
		return ""
	}
}

func (l *lines) none(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case s := <-l.ch:
		t.Fatalf("an unexpected line: %.200q", s)
	case <-time.After(within):
	}
}

const stubUser = "S-1-5-21-1-1001"

// stubHarness is a gitStub whose file operation is served by a real
// store, for stubUser.
type stubHarness struct {
	g        *gitStub
	store    *filexfer.Store
	toSvc    *lines
	toClient *lines
	dials    chan struct{} // one per dial, when set: a dial waits for it
	closed   chan struct{} // a dialed connection was closed
}

func newStubHarness(t *testing.T) *stubHarness {
	t.Helper()
	st, err := filexfer.Open(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	h := &stubHarness{store: st, toSvc: newLines(), toClient: newLines(), closed: make(chan struct{}, 10)}
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		if h.dials != nil {
			select {
			case <-h.dials:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		a, b := net.Pipe()
		go func() { _ = st.Serve(a, stubUser); a.Close() }()
		return closeSpy{b, h.closed}, nil
	}
	h.g = newGitStub(dial, filepath.Join(t.TempDir(), "bundles"), h.toSvc, h.toClient)
	h.g.offered = true // the service listed the tool
	return h
}

type closeSpy struct {
	net.Conn
	closed chan struct{}
}

func (c closeSpy) Close() error {
	select {
	case c.closed <- struct{}{}:
	default:
	}
	return c.Conn.Close()
}

// run feeds the client's lines to the stub and returns when it has read
// them all.
func (h *stubHarness) run(t *testing.T, ctx context.Context, in string) {
	t.Helper()
	if err := h.g.fromClient(ctx, strings.NewReader(in)); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

const testItemID = "01JB2Z6V9K3M4N5P6Q7R8S9XYZ"

func gitCall(id, args string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":{"name":"leash.git_transfer","arguments":` + args + "}}\n"
}

func pushArgs(bundle string) string {
	b, _ := json.Marshal(bundle)
	return `{"item_id":"` + testItemID + `","field_id":"token","op":"push","url":"https://git.example.com/o/r.git","branch":"agent/x","id":"` +
		strings.Repeat("ab", 20) + `","bundle":` + string(b) + `}`
}

// TestStubPushByReference: a push's bundle goes over the file operation;
// the call reaching the service names it by reference, in the path's
// place, every other member unchanged; the reference is the uploader's.
func TestStubPushByReference(t *testing.T) {
	h := newStubHarness(t)
	body := bytes.Repeat([]byte("pack"), 10000)
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, body, 0o600)
	h.run(t, context.Background(), gitCall("7", pushArgs(bundle)))
	got := h.toSvc.next(t)
	var m struct {
		ID     json.RawMessage `json:"id"`
		Params struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(got), &m); err != nil {
		t.Fatal(err)
	}
	ref := m.Params.Arguments["bundle_ref"]
	if string(m.ID) != "7" || ref == "" || m.Params.Arguments["bundle"] != "" || m.Params.Arguments["branch"] != "agent/x" {
		t.Fatalf("the call sent: %s", got)
	}
	want := strings.Replace(gitCall("7", pushArgs(bundle)), `"bundle":`+mustJSON(bundle), `"bundle_ref":"`+ref+`"`, 1)
	if got != want {
		t.Fatalf("the call sent:\n%s\nwant\n%s", got, want)
	}
	if _, err := h.store.Take(ref, "S-1-5-21-1-1002"); err == nil {
		t.Fatal("another user took it")
	}
	tk, err := h.store.Take(ref, stubUser)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(tk.Path); !bytes.Equal(b, body) {
		t.Fatal("the kept bundle differs")
	}
	tk.Release()
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// TestStubPushEnvelopeFirst: a push whose envelope the service would
// refuse (jsonrpc not "2.0" or absent; an id that is not a
// string or a number, or too long) passes byte for byte and no local
// file is opened for it: its bundle doesn't exist, which an open would
// have answered itself.
func TestStubPushEnvelopeFirst(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.bundle")
	good := gitCall("7", pushArgs(missing))
	for _, line := range []string{
		strings.Replace(good, `"jsonrpc":"2.0"`, `"jsonrpc":"1.0"`, 1),
		strings.Replace(good, `"jsonrpc":"2.0",`, ``, 1),
		strings.Replace(good, `"jsonrpc":"2.0"`, `"jsonrpc":2`, 1),
		gitCall("true", pushArgs(missing)),
		gitCall(`{"a":1}`, pushArgs(missing)),
		gitCall(`[7]`, pushArgs(missing)),
		gitCall(`"`+strings.Repeat("i", mcp.MaxIDLength)+`"`, pushArgs(missing)),
	} {
		h := newStubHarness(t)
		h.run(t, context.Background(), line)
		if got := h.toSvc.next(t); got != line {
			t.Errorf("sent\n%s\nwant it unchanged:\n%s", got, line)
		}
		h.toClient.none(t, 50*time.Millisecond)
	}
	// The good envelope does open it, and answers that it can't.
	h := newStubHarness(t)
	h.run(t, context.Background(), good)
	if got := h.toClient.next(t); !strings.Contains(got, "can't be opened") {
		t.Fatalf("the good envelope: %s", got)
	}
}

// TestStubPassesOtherLines: every other line passes byte for byte, a
// batch holding a git_transfer with a path and a line over the limit
// included; a fetch passes unchanged.
func TestStubPassesOtherLines(t *testing.T) {
	h := newStubHarness(t)
	long := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":"` + strings.Repeat("z", maxStubLine) + `"}}}` + "\n"
	in := []string{
		`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}` + "\n",
		`{ "jsonrpc" : "2.0", "method" : "notifications/initialized" }` + "\n",
		"[" + strings.TrimSuffix(gitCall("2", pushArgs(`C:\b\x.bundle`)), "\n") + "]\n",
		gitCall("3", `{"item_id":"`+testItemID+`","field_id":"token","op":"fetch","url":"https://git.example.com/o/r.git","branch":"main"}`),
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"Name":"leash.git_transfer","arguments":{"bundle":"C:\\b"}}}` + "\n",
		"not json\n",
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
	}
	h.run(t, context.Background(), strings.Join(in[:5], "")+long+strings.Join(in[5:], ""))
	var got strings.Builder
	for got.Len() < len(strings.Join(in, ""))+len(long) {
		got.WriteString(h.toSvc.next(t))
	}
	if want := strings.Join(in[:5], "") + long + strings.Join(in[5:], ""); got.String() != want {
		t.Fatalf("the lines changed (%d bytes, want %d)", got.Len(), len(want))
	}
}

// TestStubRefuses: a git_transfer call with a member named twice (at
// each level), a bundle_ref from the client, both members, or a path not
// in its form is answered by the stub and never sent.
func TestStubRefuses(t *testing.T) {
	h := newStubHarness(t)
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("x"), 0o600)
	args := pushArgs(bundle)
	ref := `"bundle_ref":"00112233445566778899aabbccddeeff"`
	for name, line := range map[string]string{
		"twice at the top":  strings.Replace(gitCall("1", args), `"jsonrpc":"2.0"`, `"jsonrpc":"2.0","jsonrpc":"2.0"`, 1),
		"twice in params":   strings.Replace(gitCall("1", args), `"name":"leash.git_transfer"`, `"name":"leash.git_transfer","name":"leash.git_transfer"`, 1),
		"twice in args":     gitCall("1", strings.Replace(args, `"op":"push"`, `"op":"push","op":"push"`, 1)),
		"bundle twice":      gitCall("1", strings.Replace(args, `"op":"push"`, `"bundle":"C:\\a","op":"push"`, 1)),
		"a bundle_ref":      gitCall("1", strings.Replace(args, `"bundle":`+mustJSON(bundle), ref, 1)),
		"both":              gitCall("1", strings.Replace(args, `"op":"push"`, ref+`,"op":"push"`, 1)),
		"a fetch with ref":  gitCall("1", `{"op":"fetch",`+ref+`}`),
		"a relative bundle": gitCall("1", pushArgs("x.bundle")),
		"a bundle number":   gitCall("1", strings.Replace(args, `"bundle":`+mustJSON(bundle), `"bundle":1`, 1)),
	} {
		h.run(t, context.Background(), line)
		got := h.toClient.next(t)
		if !strings.Contains(got, `"id":1,`) || !strings.Contains(got, `\"code\":\"bad_request\"`) || !strings.Contains(got, `"isError":true`) {
			t.Errorf("%s: %s", name, got)
		}
		h.toSvc.none(t, 50*time.Millisecond)
	}
}

// TestStubUploadDoesNotHoldLines: while a bundle is sent, other lines
// pass; a cancel of the push ends its upload, and the call is never
// sent, nor the cancel (the service never saw the call).
func TestStubUploadDoesNotHoldLines(t *testing.T) {
	h := newStubHarness(t)
	h.dials = make(chan struct{})
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("x"), 0o600)
	ping := `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n"
	cancel := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"p"}}` + "\n"
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- h.g.fromClient(context.Background(), pr) }()
	send(t, pw, gitCall(`"p"`, pushArgs(bundle)))
	send(t, pw, ping)
	if got := h.toSvc.next(t); got != ping {
		t.Fatalf("got %q; want the ping", got)
	}
	send(t, pw, cancel)
	h.toSvc.none(t, 200*time.Millisecond)
	h.toClient.none(t, 10*time.Millisecond)
	pw.Close()
	<-done
	h.g.wg.Wait()
	h.toSvc.none(t, 10*time.Millisecond)

	// A cancel during the upload itself closes its connection.
	h = newStubHarness(t)
	big := filepath.Join(t.TempDir(), "big.bundle")
	os.WriteFile(big, make([]byte, 4<<20), 0o600)
	blocked := make(chan struct{})
	h.g.dialFile = func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go func() { <-blocked; a.Close() }() // reads nothing: the upload stalls
		return closeSpy{b, h.closed}, nil
	}
	defer close(blocked)
	pr, pw = io.Pipe()
	go func() { done <- h.g.fromClient(context.Background(), pr) }()
	send(t, pw, gitCall("9", pushArgs(big)))
	time.Sleep(100 * time.Millisecond)
	send(t, pw, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}`+"\n")
	select {
	case <-h.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the upload's connection was not closed")
	}
	pw.Close()
	<-done
	h.g.wg.Wait()
	h.toSvc.none(t, 10*time.Millisecond)
	h.toClient.none(t, 10*time.Millisecond)
}

// send writes s to w, failing the test if the stub doesn't take it
// within 5 s (a stub that holds its input up).
func send(t *testing.T, w io.Writer, s string) {
	t.Helper()
	done := make(chan struct{})
	go func() { io.WriteString(w, s); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stub took no more input")
	}
}

// answerLine is the service's answer to a call, in its form.
func answerLine(id string, a mcp.GitAnswer) string {
	return string(gitAnswerLine(id, a, false))
}

// TestStubFetchDownload: an answer that names a bundle by reference is
// taken into the member's folder and answered with its path; the id is
// matched with its type; a download that fails keeps the tip and says
// only the file is missing, leaving nothing behind.
func TestStubFetchDownload(t *testing.T) {
	h := newStubHarness(t)
	tip := strings.Repeat("cd", 20)
	body := []byte("a fetched bundle")
	ref, err := h.store.OfferFile(context.Background(), stubUser, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	h.run(t, context.Background(), gitCall("1", `{"op":"fetch"}`)+gitCall(`"2"`, `{"op":"fetch"}`))
	h.toSvc.next(t)
	h.toSvc.next(t)
	// The answer to "1" (a string) is not the answer to 1: it passes.
	wrong := answerLine(`"1"`, mcp.GitAnswer{Op: "fetch", OK: true, Tip: tip, BundleRef: ref})
	in := wrong + answerLine("1", mcp.GitAnswer{Op: "fetch", OK: true, Tip: tip, BundleRef: ref}) +
		answerLine(`"2"`, mcp.GitAnswer{Op: "fetch", OK: true, Tip: tip, BundleRef: strings.Repeat("0", 32)})
	if err := h.g.fromService(context.Background(), strings.NewReader(in)); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	h.g.wg.Wait()
	got := map[string]mcp.GitAnswer{}
	for range 3 {
		l := h.toClient.next(t)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Result struct {
				SC mcp.GitAnswer `json:"structuredContent"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		if string(m.ID) == `"1"` && l != wrong {
			t.Errorf("the answer to \"1\" changed: %s", l)
		}
		got[string(m.ID)] = m.Result.SC
	}
	a := got["1"]
	if !a.OK || a.Tip != tip || a.BundleRef != "" || a.Bundle == "" {
		t.Fatalf("the answer to 1: %+v", a)
	}
	if b, _ := os.ReadFile(a.Bundle); !bytes.Equal(b, body) {
		t.Fatal("the written bundle differs")
	}
	b := got[`"2"`]
	if b.OK || b.Tip != tip || b.Error != "bundle_missing" || b.Bundle != "" || b.BundleRef != "" {
		t.Fatalf("a failed download: %+v", b)
	}
	ents, _ := os.ReadDir(h.g.dir)
	if len(ents) != 1 {
		t.Fatalf("the folder holds %d files", len(ents))
	}
}

// TestStubDownloadChecked: bytes that don't match the announced length
// or SHA-256 are not kept, and no .part is left.
func TestStubDownloadChecked(t *testing.T) {
	h := newStubHarness(t)
	sum := sha256.Sum256([]byte("abc"))
	h.g.dialFile = func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 4096)
			a.Read(buf)
			io.WriteString(a, `{"length":3,"sha256":"`+filexfer.SumHex(sum)+`"}`+"\nabd")
			a.Close()
		}()
		return b, nil
	}
	h.g.watched[`1`] = true
	a := h.g.download(context.Background(), mcp.GitAnswer{Op: "fetch", OK: true, Tip: "t", BundleRef: strings.Repeat("1", 32)})
	if a.OK || a.Error != "bundle_missing" || a.Tip != "t" {
		t.Fatalf("%+v", a)
	}
	if ents, _ := os.ReadDir(h.g.dir); len(ents) != 0 {
		t.Fatalf("left: %v", ents)
	}
}

// TestStubBundleNotSent: a push whose bundle can't be handed to the
// service (the channel, or the store refusing it) is answered
// bundle_not_sent by the stub, and the call is never sent.
func TestStubBundleNotSent(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("x"), 0o600)
	for name, dial := range map[string]func(*stubHarness) func(context.Context) (io.ReadWriteCloser, error){
		"no channel": func(*stubHarness) func(context.Context) (io.ReadWriteCloser, error) {
			return func(context.Context) (io.ReadWriteCloser, error) { return nil, errors.New("no service") }
		},
		"refused": func(h *stubHarness) func(context.Context) (io.ReadWriteCloser, error) {
			return func(context.Context) (io.ReadWriteCloser, error) {
				a, b := net.Pipe()
				go io.Copy(io.Discard, a) // the request and the bytes
				go func() {
					io.WriteString(a, `{"error":"no_room"}`+"\n")
					a.Close()
				}()
				return b, nil
			}
		},
	} {
		h := newStubHarness(t)
		h.g.dialFile = dial(h)
		h.run(t, context.Background(), gitCall("4", pushArgs(bundle)))
		h.g.wg.Wait()
		got := h.toClient.next(t)
		if !strings.Contains(got, `\"error\":\"bundle_not_sent\"`) || !strings.Contains(got, `"id":4,`) {
			t.Errorf("%s: %s", name, got)
		}
		h.toSvc.none(t, 20*time.Millisecond)
	}
}

// TestStubBundleFileChecks: the push's bundle must be the file itself,
// with one name, at an absolute path; each refusal is bad_bundle with
// its reason, and nothing is uploaded.
func TestStubBundleFileChecks(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "b.bundle")
	if err := os.WriteFile(good, []byte("a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ name, path, why string }{
		{"relative", "b.bundle", "not absolute"},
		{"a folder", dir, ""}, // refused at the open on Windows, by its type elsewhere
	}
	hard := filepath.Join(dir, "hard.bundle")
	other := filepath.Join(dir, "other.bundle")
	os.WriteFile(other, []byte("a bundle"), 0o600)
	if err := os.Link(other, hard); err == nil {
		cases = append(cases, struct{ name, path, why string }{"a hard link", hard, "more than one name"})
	} else {
		t.Logf("no hard link: %v", err)
	}
	link := filepath.Join(dir, "link.bundle")
	if err := os.Symlink(good, link); err == nil {
		cases = append(cases, struct{ name, path, why string }{"a symbolic link", link, "a link"})
	} else {
		t.Logf("no symbolic link: %v", err)
	}
	cases = append(cases, platformBundleCases(dir)...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newStubHarness(t)
			ref, code, why := h.g.upload(context.Background(), tc.path)
			if ref != "" || code != "bad_bundle" || !strings.Contains(why, tc.why) {
				t.Fatalf("%q: %q %q %q, want bad_bundle with %q", tc.path, ref, code, why, tc.why)
			}
		})
	}
	h := newStubHarness(t)
	if ref, code, why := h.g.upload(context.Background(), good); ref == "" {
		t.Fatalf("the file itself: %q %q", code, why)
	}
}

// TestStubRefForm: a reference is 32 lowercase hex digits; an answer
// naming any other is bundle_missing, with no file made.
func TestStubRefForm(t *testing.T) {
	for _, ref := range []string{strings.Repeat("a", 32), "0123456789abcdef0123456789abcdef"} {
		if !isRef(ref) {
			t.Errorf("%q refused", ref)
		}
	}
	for _, ref := range []string{"", strings.Repeat("a", 31), strings.Repeat("A", 32), strings.Repeat("g", 32), "../../../../../../../../../../x/y", strings.Repeat("a", 33)} {
		if isRef(ref) {
			t.Errorf("%q taken", ref)
		}
	}
	h := newStubHarness(t)
	a := h.g.download(context.Background(), mcp.GitAnswer{Op: "fetch", OK: true, Tip: strings.Repeat("ab", 20), BundleRef: strings.Repeat("A", 32)})
	if a.OK || a.Error != "bundle_missing" || a.Bundle != "" {
		t.Fatalf("%+v", a)
	}
	if ents, _ := os.ReadDir(h.g.dir); len(ents) != 0 {
		t.Fatalf("files made: %v", ents)
	}
}

// TestStubTidy: at a stub's start, fetched bundles older than a day and
// part files not written for partUnused are removed; newer ones, and
// files not named as the stub names them, are left.
func TestStubTidy(t *testing.T) {
	dir := t.TempDir()
	g := newGitStub(nil, dir, io.Discard, io.Discard)
	now := time.Now()
	ref := func(c string) string { return strings.Repeat(c, 32) }
	files := map[string]time.Duration{ // name: age
		ref("a") + ".bundle":                       25 * time.Hour,
		ref("b") + ".bundle":                       23 * time.Hour,
		ref("c") + ".bundle.part":                  partUnused + time.Minute,
		ref("d") + ".bundle.part":                  partUnused - time.Minute,
		ref("f") + ".bundle.0123456789abcdef.part": partUnused + time.Minute,
		ref("9") + ".bundle.0123456789abcdef.part": partUnused - time.Minute,
		ref("8") + ".bundle.0123456789ABCDEF.part": partUnused + time.Minute,
		ref("7") + ".bundle.0123.part":             partUnused + time.Minute,
		"notes.txt":                                48 * time.Hour,
		ref("E") + ".bundle":                       48 * time.Hour,
	}
	for name, age := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	g.tidy(now)
	gone := map[string]bool{ref("a") + ".bundle": true, ref("c") + ".bundle.part": true, ref("f") + ".bundle.0123456789abcdef.part": true}
	for name := range files {
		_, err := os.Lstat(filepath.Join(dir, name))
		if gone[name] != os.IsNotExist(err) {
			t.Errorf("%s: removed %v, want %v", name, os.IsNotExist(err), gone[name])
		}
	}
}

// TestStubLongLineHeld: a line over maxStubLine is passed in parts, the
// last one marked, and holds the writer from its first part to its last:
// a line written meanwhile (an upload's call) comes after it, whole.
func TestStubLongLineHeld(t *testing.T) {
	long := strings.Repeat("x", maxStubLine+200<<10)
	for _, end := range []string{"\n", ""} { // a line, and one cut by the end of input
		var parts []bool
		var got strings.Builder
		err := readLines(strings.NewReader(long+end+"short\n"), func(b []byte) error {
			got.WriteString("[" + string(b) + "]")
			return nil
		}, func(b []byte, last bool) error {
			parts = append(parts, last)
			got.Write(b)
			return nil
		})
		if !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if len(parts) < 2 || !parts[len(parts)-1] || slices.Contains(parts[:len(parts)-1], true) {
			t.Fatalf("end %q: parts' last marks %v", end, parts)
		}
		if want := long + end + "[short\n]"; end == "" {
			if got.String() != long+"short\n" {
				t.Fatal("a cut line's parts differ")
			}
		} else if got.String() != want {
			t.Fatal("the parts differ")
		}
	}

	var out lines
	out.ch = make(chan string, 10)
	w := &lineWriter{w: &out}
	if err := w.part([]byte("first "), false); err != nil {
		t.Fatal(err)
	}
	wrote := make(chan struct{})
	go func() { _ = w.write([]byte("other\n")); close(wrote) }()
	select {
	case <-wrote:
		t.Fatal("a line came between a long line's parts")
	case <-time.After(100 * time.Millisecond):
	}
	if err := w.part([]byte("last\n"), true); err != nil {
		t.Fatal(err)
	}
	<-wrote
	for _, want := range []string{"first ", "last\n", "other\n"} {
		if s := out.next(t); s != want {
			t.Fatalf("%q, want %q", s, want)
		}
	}
}

// TestStubCancelAfterSend: a cancel that comes as the push's call is
// being sent (here, while its write is under way) is passed on to the
// service, after the call; never dropped.
func TestStubCancelAfterSend(t *testing.T) {
	h := newStubHarness(t)
	cancel := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}` + "\n"
	cw := &cancelWriter{lines: h.toSvc, cancel: func() { h.run(t, context.Background(), cancel) }}
	h.g.toService.w = cw
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("pack"), 0o600)
	h.run(t, context.Background(), gitCall("7", pushArgs(bundle)))
	if got := h.toSvc.next(t); !strings.Contains(got, `"bundle_ref"`) {
		t.Fatal(got)
	}
	if got := h.toSvc.next(t); got != cancel {
		t.Fatalf("%q, want the cancel passed on", got)
	}
}

// cancelWriter, on the push's call, has the client's cancel come while
// the call's write is under way.
type cancelWriter struct {
	*lines
	cancel func()
	once   sync.Once
}

func (c *cancelWriter) Write(p []byte) (int, error) {
	n, err := c.lines.Write(p)
	if bytes.Contains(p, []byte(`"bundle_ref"`)) {
		c.once.Do(func() {
			done := make(chan struct{})
			go func() { c.cancel(); close(done) }()
			select {
			case <-done:
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
	return n, err
}

// TestStubTransfersOff: until the service lists leash.git_transfer, a
// push passes byte for byte (the service answers it has no such tool);
// once a tools/list answer lists it, a push's bundle is sent by
// reference.
func TestStubTransfersOff(t *testing.T) {
	h := newStubHarness(t)
	h.g.offered = false
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("pack"), 0o600)
	call := gitCall("7", pushArgs(bundle))
	h.run(t, context.Background(), call)
	if got := h.toSvc.next(t); got != call {
		t.Fatalf("with transfers off: %s", got)
	}
	refuse := gitCall("8", `{"op":"push","bundle_ref":"x"}`)
	h.run(t, context.Background(), refuse)
	if got := h.toSvc.next(t); got != refuse {
		t.Fatalf("with transfers off, a call the stub would refuse: %s", got)
	}
	list := `{"jsonrpc":"2.0","id":9,"method":"tools/list"}` + "\n"
	h.run(t, context.Background(), list)
	h.toSvc.next(t)
	for _, tools := range []string{`[{"name":"leash.run"}]`, `[{"name":"leash.git_transfer"}]`} {
		if tools != `[{"name":"leash.run"}]` {
			h.run(t, context.Background(), list)
			h.toSvc.next(t)
		}
		answer := `{"jsonrpc":"2.0","id":9,"result":{"tools":` + tools + `}}` + "\n"
		if err := h.g.fromService(context.Background(), strings.NewReader(answer)); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		h.toClient.next(t)
		h.run(t, context.Background(), call)
		got := h.toSvc.next(t)
		if offered := strings.Contains(got, `"bundle_ref"`); offered != strings.Contains(tools, "git_transfer") {
			t.Fatalf("tools %s: the call sent %s", tools, got)
		}
	}
}

// TestStubWriteDeadlines: each write to the service's channel has a
// deadline; a file operation whose service stops reading ends within
// the stall limit, bundle_not_sent.
func TestStubWriteDeadlines(t *testing.T) {
	dw := &deadlineWriter{}
	g := newGitStub(nil, t.TempDir(), dw, io.Discard)
	if err := g.toService.write([]byte("a line\n")); err != nil {
		t.Fatal(err)
	}
	if err := g.toService.part([]byte("a part"), true); err != nil {
		t.Fatal(err)
	}
	if dw.set != 2 {
		t.Fatalf("%d deadlines set for 2 writes", dw.set)
	}

	old := filexfer.Stall
	filexfer.Stall = 200 * time.Millisecond
	t.Cleanup(func() { filexfer.Stall = old })
	stuck := func(context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close() })
		return b, nil // nobody reads a
	}
	g = newGitStub(stuck, t.TempDir(), io.Discard, io.Discard)
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("pack"), 0o600)
	start := time.Now()
	_, code, _ := g.upload(context.Background(), bundle)
	if code != codeNotSent || time.Since(start) > 5*time.Second {
		t.Fatalf("%q after %v", code, time.Since(start))
	}
}

type deadlineWriter struct{ set int }

func (d *deadlineWriter) Write(p []byte) (int, error)      { return len(p), nil }
func (d *deadlineWriter) SetWriteDeadline(time.Time) error { d.set++; return nil }

// TestStubCheckStatusDownload: a pending fetch's outcome, from
// leash.check_status, that names a bundle is taken as a fetch's answer
// is: the bundle is written and named by path.
func TestStubCheckStatusDownload(t *testing.T) {
	h := newStubHarness(t)
	body := []byte("a fetched bundle")
	ref, err := h.store.OfferFile(context.Background(), stubUser, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	h.run(t, context.Background(), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"leash.check_status","arguments":{"request_id":"r"}}}`+"\n")
	h.toSvc.next(t)
	tip := strings.Repeat("cd", 20)
	in := answerLine("3", mcp.GitAnswer{Op: "fetch", OK: true, Tip: tip, BundleRef: ref})
	if err := h.g.fromService(context.Background(), strings.NewReader(in)); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	h.g.wg.Wait()
	var m struct {
		Result struct {
			SC mcp.GitAnswer `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(h.toClient.next(t)), &m); err != nil {
		t.Fatal(err)
	}
	a := m.Result.SC
	if !a.OK || a.BundleRef != "" || a.Bundle == "" {
		t.Fatalf("%+v", a)
	}
	if b, _ := os.ReadFile(a.Bundle); !bytes.Equal(b, body) {
		t.Fatal("the written bundle differs")
	}
}

// TestStubSecondPushSameID: a push whose id is still being uploaded is
// refused at once; the first goes on, and its call is sent once.
func TestStubSecondPushSameID(t *testing.T) {
	h := newStubHarness(t)
	h.dials = make(chan struct{})
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("pack"), 0o600)
	h.run(t, context.Background(), gitCall("7", pushArgs(bundle)))
	h.run(t, context.Background(), gitCall("7", pushArgs(bundle)))
	if got := h.toClient.next(t); !strings.Contains(got, "still being sent") || !strings.Contains(got, `"id":7`) {
		t.Fatalf("the second push: %s", got)
	}
	h.dials <- struct{}{}
	if got := h.toSvc.next(t); !strings.Contains(got, `"bundle_ref"`) {
		t.Fatal(got)
	}
	h.toSvc.none(t, 200*time.Millisecond)
}

// TestStubOffAsBefore: while transfers are off the stub's real pump is
// as it was before them: an old bundle in the folder is left; bytes pass
// at once, a partial line included; no deadline is set on the channel;
// a push and a check_status answer naming a bundle pass byte for byte,
// and no file operation is dialed.
func TestStubOffAsBefore(t *testing.T) {
	if gitTransfersOn {
		t.Skip("transfers are on")
	}
	dir := t.TempDir()
	old := filepath.Join(dir, strings.Repeat("a", 32)+".bundle")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	long := time.Now().Add(-48 * time.Hour)
	os.Chtimes(old, long, long)
	stubSide, svcSide := net.Pipe()
	conn := &deadlineConn{Conn: stubSide}
	dialed := false
	git := stubGit{dir: dir, dialFile: func(context.Context) (io.ReadWriteCloser, error) {
		dialed = true
		return nil, errors.New("no file operation")
	}}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() { done <- pump(context.Background(), conn, inR, outW, io.Discard, git) }()

	read := func(r io.Reader, n int) string {
		t.Helper()
		b := make([]byte, n)
		got := make(chan error, 1)
		go func() { _, err := io.ReadFull(r, b); got <- err }()
		select {
		case err := <-got:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%d bytes did not pass", n)
		}
		return string(b)
	}
	partial := `{"jsonrpc":"2.0","id":1,"meth`
	go inW.Write([]byte(partial))
	if got := read(svcSide, len(partial)); got != partial {
		t.Fatalf("the partial line: %q", got)
	}
	bundle := filepath.Join(t.TempDir(), "in.bundle")
	os.WriteFile(bundle, []byte("pack"), 0o600)
	push := gitCall("7", pushArgs(bundle))
	go inW.Write([]byte(push))
	if got := read(svcSide, len(push)); got != push {
		t.Fatalf("the push: %q", got)
	}
	check := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"leash.check_status","arguments":{"request_id":"r"}}}` + "\n"
	go inW.Write([]byte(check))
	read(svcSide, len(check))
	answer := answerLine("3", mcp.GitAnswer{Op: "fetch", OK: true, Tip: strings.Repeat("cd", 20), BundleRef: strings.Repeat("b", 32)})
	go svcSide.Write([]byte(answer))
	if got := read(outR, len(answer)); got != answer {
		t.Fatalf("the check_status answer: %q", got)
	}
	inW.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump did not end")
	}
	if dialed || conn.deadlines() != 0 {
		t.Fatalf("dialed %v, deadlines %d", dialed, conn.deadlines())
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("the old bundle: %v", err)
	}
}

// deadlineConn counts the deadlines set on it.
type deadlineConn struct {
	net.Conn
	mu sync.Mutex
	n  int
}

func (c *deadlineConn) SetWriteDeadline(d time.Time) error {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(d)
}

func (c *deadlineConn) SetReadDeadline(d time.Time) error {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(d)
}

func (c *deadlineConn) SetDeadline(d time.Time) error {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return c.Conn.SetDeadline(d)
}

func (c *deadlineConn) deadlines() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// fetchable offers body in h's store and answers a fetch's answer naming
// it.
func (h *stubHarness) fetchable(t *testing.T, body []byte) mcp.GitAnswer {
	t.Helper()
	ref, err := h.store.OfferFile(context.Background(), stubUser, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	return mcp.GitAnswer{Op: "fetch", OK: true, Tip: strings.Repeat("ab", 20), BundleRef: ref}
}

// TestStubDownloadPartOfItsOwn: a part file a stopped download left
// under the bundle's old name, and one of the new form, aren't in the
// way; an old one is removed at the download, a recent one is left (it
// may be another download's); no bundle is removed by a download.
func TestStubDownloadPartOfItsOwn(t *testing.T) {
	h := newStubHarness(t)
	body := []byte("a fetched bundle")
	a := h.fetchable(t, body)
	if err := os.MkdirAll(h.g.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-partUnused - time.Minute)
	leftovers := map[string]bool{ // name: removed at the download
		a.BundleRef + ".bundle.part":                  true,
		a.BundleRef + ".bundle.00000000000000aa.part": false,
		strings.Repeat("c", 32) + ".bundle":           false,
	}
	for name, gone := range leftovers {
		p := filepath.Join(h.g.dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if gone || strings.HasSuffix(name, ".bundle") {
			if err := os.Chtimes(p, old.Add(-48*time.Hour), old.Add(-48*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	got := h.g.download(context.Background(), a)
	if !got.OK || got.Bundle != filepath.Join(h.g.dir, a.BundleRef+".bundle") {
		t.Fatalf("with part files left: %+v", got)
	}
	if b, err := os.ReadFile(got.Bundle); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("the bundle: %q, %v", b, err)
	}
	for name, gone := range leftovers {
		_, err := os.Lstat(filepath.Join(h.g.dir, name))
		if gone != os.IsNotExist(err) {
			t.Errorf("%s: removed %v, want %v", name, os.IsNotExist(err), gone)
		}
	}
	if parts := partFiles(t, h.g.dir); len(parts) != 1 {
		t.Errorf("part files after the download: %v, want only the recent one left", parts)
	}
}

func partFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".part") {
			parts = append(parts, e.Name())
		}
	}
	return parts
}

// TestStubDownloadAgain: a second download of a bundle already in place
// (the same answer twice, or two at the same time) answers the file
// there when it is that bundle, byte for byte, without replacing it,
// even while it is held open; any other file under its name is
// bundle_missing, and is left as it is.
func TestStubDownloadAgain(t *testing.T) {
	h := newStubHarness(t)
	body := []byte("a fetched bundle")
	a := h.fetchable(t, body)
	first := h.g.download(context.Background(), a)
	if !first.OK {
		t.Fatalf("the first download: %+v", first)
	}
	before, err := os.Stat(first.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(first.Bundle) // git reading it
	if err != nil {
		t.Fatal(err)
	}
	again := h.g.download(context.Background(), a)
	held.Close()
	if !again.OK || again.Bundle != first.Bundle {
		t.Fatalf("the same answer again: %+v", again)
	}
	if after, err := os.Stat(first.Bundle); err != nil || !os.SameFile(before, after) {
		t.Fatalf("the file was replaced (%v)", err)
	}

	// Two at the same time: both answer the one file.
	var wg sync.WaitGroup
	answers := make([]mcp.GitAnswer, 2)
	b2 := []byte("another fetched bundle")
	a2 := h.fetchable(t, b2)
	for i := range answers {
		wg.Add(1)
		go func() { defer wg.Done(); answers[i] = h.g.download(context.Background(), a2) }()
	}
	wg.Wait()
	for i, got := range answers {
		if !got.OK || got.Bundle != filepath.Join(h.g.dir, a2.BundleRef+".bundle") {
			// A download that finds the other's file while it still has
			// its part's name too (two names) is refused, never wrong.
			if got.Error != "bundle_missing" {
				t.Fatalf("at the same time, %d: %+v", i, got)
			}
			t.Logf("at the same time, %d: %s", i, got.Reason)
		}
	}

	// Another file under its name: bundle_missing, the file kept.
	for name, write := range map[string]func(p string) error{
		"other bytes":   func(p string) error { return os.WriteFile(p, []byte("a fetched bundlE"), 0o600) },
		"a longer file": func(p string) error { return os.WriteFile(p, append(slices.Clone(body), 'x'), 0o600) },
		"a hard link": func(p string) error {
			src := filepath.Join(t.TempDir(), "src")
			if err := os.WriteFile(src, body, 0o600); err != nil {
				return err
			}
			return os.Link(src, p)
		},
		"a folder": func(p string) error { return os.Mkdir(p, 0o700) },
		// A link to the very bundle: refused (the link itself is read,
		// never what it names). Where links need a privilege the file is
		// left with no link, and is refused as other bytes.
		"a symbolic link": func(p string) error {
			src := filepath.Join(t.TempDir(), "src")
			if err := os.WriteFile(src, body, 0o600); err != nil {
				return err
			}
			if err := os.Symlink(src, p); err != nil {
				t.Logf("no symbolic link: %v", err)
				return os.WriteFile(p, []byte("x"), 0o600)
			}
			return nil
		},
	} {
		h := newStubHarness(t)
		a := h.fetchable(t, body)
		if err := os.MkdirAll(h.g.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		final := filepath.Join(h.g.dir, a.BundleRef+".bundle")
		if err := write(final); err != nil {
			t.Fatal(err)
		}
		was, _ := os.Readlink(final)
		if was == "" {
			b, _ := os.ReadFile(final)
			was = string(b)
		}
		got := h.g.download(context.Background(), a)
		if got.OK || got.Error != "bundle_missing" || got.Bundle != "" || !strings.Contains(got.Reason, "another file has its name") {
			t.Fatalf("%s: %+v", name, got)
		}
		now, _ := os.Readlink(final)
		if now == "" {
			b, _ := os.ReadFile(final)
			now = string(b)
		}
		if now != was {
			t.Fatalf("%s: the file there was changed", name)
		}
		if parts := partFiles(t, h.g.dir); len(parts) != 0 {
			t.Fatalf("%s: part files left: %v", name, parts)
		}
	}
}
