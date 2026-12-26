package main

// The stub's part in a git transfer (AGENT-PLAN §4.9 "Git transfers",
// "The bundle's way"). The service never opens a member's path: for a
// push, the stub reads the agent's bundle (as the member), sends it over
// the channel's file operation and puts the reference it got in place of
// the path; for a fetch, it takes the bundle the answer names by
// reference and puts the path it wrote in its place. Every other line
// passes byte for byte. The stub is no trust boundary: any program of
// the member can speak to the channel, and the service checks
// everything again; what the stub refuses here it refuses so that the
// agent gets a plain answer.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/mcp"
)

// codeNotSent answers a push whose bundle could not be handed to the
// service: nothing was asked or sent (chosen; not in the spec).
const codeNotSent = "bundle_not_sent"

// maxStubLine bounds a line the stub reads whole; a longer one passes
// through unread (the service refuses it).
const maxStubLine = 1 << 20

// member is one member of a JSON object, in its order.
type member struct {
	name string
	raw  json.RawMessage
}

// members reads raw as exactly one JSON object, keeping its members in
// order and as they are.
func members(raw []byte) ([]member, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	var ms []member
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, false
		}
		name, ok := t.(string)
		if !ok {
			return nil, false
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, false
		}
		ms = append(ms, member{name, v})
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return ms, true
}

// get is the value of the member named name (exactly), and how many
// there are.
func get(ms []member, name string) (json.RawMessage, int) {
	var v json.RawMessage
	n := 0
	for _, m := range ms {
		if m.name == name {
			v = m.raw
			n++
		}
	}
	return v, n
}

// foldAll is the values of every member named name without regard to
// case: what the service may read, whichever of them it takes.
func foldAll(ms []member, name string) []json.RawMessage {
	var vs []json.RawMessage
	for _, m := range ms {
		if strings.EqualFold(m.name, name) {
			vs = append(vs, m.raw)
		}
	}
	return vs
}

// foldSays reports whether any member named name without regard to case
// is the string want.
func foldSays(ms []member, name, want string) bool {
	for _, v := range foldAll(ms, name) {
		if s, ok := jsonString(v); ok && s == want {
			return true
		}
	}
	return false
}

// foldObjects is every member named name without regard to case that is
// an object, as its members.
func foldObjects(ms []member, name string) [][]member {
	var objs [][]member
	for _, v := range foldAll(ms, name) {
		if o, ok := members(v); ok {
			objs = append(objs, o)
		}
	}
	return objs
}

// variant reports whether a member's name differs from one of known only
// by case: the stub would not see it, and the service would read it.
func variant(ms []member, known []string) bool {
	for _, m := range ms {
		for _, k := range known {
			if m.name != k && strings.EqualFold(m.name, k) {
				return true
			}
		}
	}
	return false
}

// The names the service reads at a git_transfer call's three levels.
var (
	topNames    = []string{"jsonrpc", "id", "method", "params", "result", "error"}
	paramsNames = []string{"name", "arguments"}
	gitArgNames = []string{"item_id", "field_id", "op", "url", "branch", "id", "bundle", "bundle_ref", "have", "timeout_seconds"}
)

// caseVariantCall reports whether top may be a git_transfer call, by any
// reading of its names, exact or without regard to case (whichever
// member the service's decoding takes), and has a member at one of its
// three levels named as a known one but for case. Nothing is emulated:
// when any reading says git_transfer, every case variant is refused. id
// is the call's id for the refusal: the exact member's, else one read
// without regard to case ("null" if there is none).
func caseVariantCall(top []member) (id string, ok bool) {
	params := foldObjects(top, "params")
	git := false
	for _, pm := range params {
		git = git || foldSays(pm, "name", mcp.ToolGitTransfer)
	}
	if !git || !foldSays(top, "method", "tools/call") {
		return "", false
	}
	found := variant(top, topNames)
	for _, pm := range params {
		found = found || variant(pm, paramsNames)
		for _, am := range foldObjects(pm, "arguments") {
			found = found || variant(am, gitArgNames)
		}
	}
	if !found {
		return "", false
	}
	raw, n := get(top, "id")
	if n == 0 {
		if all := foldAll(top, "id"); len(all) > 0 {
			raw = all[len(all)-1]
		}
	}
	if id = compactID(raw); id == "" {
		id = "null"
	}
	return id, true
}

func repeated(ms []member) bool {
	seen := map[string]bool{}
	for _, m := range ms {
		if seen[m.name] {
			return true
		}
		seen[m.name] = true
	}
	return false
}

func encodeObject(ms []member) []byte {
	b := []byte{'{'}
	for i, m := range ms {
		if i > 0 {
			b = append(b, ',')
		}
		k, _ := json.Marshal(m.name)
		b = append(b, k...)
		b = append(b, ':')
		b = append(b, m.raw...)
	}
	return append(b, '}')
}

func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// compactID is an id as the service repeats it: compacted, so that a
// number and a string never match (1 is not "1").
func compactID(raw json.RawMessage) string {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return ""
	}
	return b.String()
}

// callKind is what the stub does with a client's line.
type callKind int

const (
	passLine   callKind = iota // byte for byte
	pushCall                   // a push whose bundle the stub sends
	watchCall                  // a call whose answer may name a bundle
	refuseCall                 // answered by the stub
	cancelNote                 // notifications/cancelled
	listCall                   // a tools/list call: its answer says if the git tool is offered
)

// classified is a client's line as the stub reads it.
type classified struct {
	kind   callKind
	id     string // compacted
	why    string // refuseCall's reason
	bundle string // pushCall's path
	// top, params and args are the call's members, for the rewriting.
	top, params, args []member
}

// classify reads one client line. Only a single tools/call of
// leash.git_transfer is read closely; anything else passes, a batch
// included (the service refuses a path in it). A git_transfer call with
// a member named twice at any of its three levels, a bundle_ref, or
// both bundle and bundle_ref is refused here, and so is one, as the
// service reads it, with a member named as a known one but for case.
func classify(line []byte) classified {
	top, ok := members(line)
	if !ok {
		return classified{kind: passLine}
	}
	// A name the service would read and the stub would not: refused
	// before anything of the call is read, any file included.
	if id, ok := caseVariantCall(top); ok {
		return classified{kind: refuseCall, id: id, why: "a member's name differs from a known one only by case"}
	}
	method, _ := get(top, "method")
	m, _ := jsonString(method)
	idRaw, _ := get(top, "id")
	id := compactID(idRaw)
	if m == "notifications/cancelled" {
		params, _ := get(top, "params")
		pm, _ := members(params)
		rid, _ := get(pm, "requestId")
		return classified{kind: cancelNote, id: compactID(rid)}
	}
	if m == "tools/list" && id != "" {
		return classified{kind: listCall, id: id}
	}
	if m != "tools/call" {
		return classified{kind: passLine}
	}
	params, _ := get(top, "params")
	pm, ok := members(params)
	if !ok {
		return classified{kind: passLine}
	}
	nameRaw, _ := get(pm, "name")
	name, _ := jsonString(nameRaw)
	switch name {
	case mcp.ToolCheckStatus:
		return classified{kind: watchCall, id: id}
	case mcp.ToolGitTransfer:
	default:
		return classified{kind: passLine}
	}
	if id == "" {
		return classified{kind: passLine}
	}
	argsRaw, _ := get(pm, "arguments")
	am, ok := members(argsRaw)
	if !ok {
		return classified{kind: passLine}
	}
	c := classified{id: id, top: top, params: pm, args: am}
	if repeated(top) || repeated(pm) || repeated(am) {
		c.kind, c.why = refuseCall, "a member is named twice"
		return c
	}
	// The envelope as the service reads it, before any local file is
	// opened for the call: jsonrpc "2.0" and an id it allows. Otherwise
	// the line passes, and the service refuses it.
	verRaw, _ := get(top, "jsonrpc")
	if ver, _ := jsonString(verRaw); ver != "2.0" || !mcp.ValidID(idRaw) {
		return classified{kind: passLine}
	}
	if _, n := get(am, "bundle_ref"); n > 0 {
		c.kind, c.why = refuseCall, "bundle_ref: the connector sets it; give bundle, the file's path"
		return c
	}
	opRaw, _ := get(am, "op")
	op, _ := jsonString(opRaw)
	bundleRaw, n := get(am, "bundle")
	if op != "push" || n == 0 {
		// A fetch, or a call the service answers bad_request.
		c.kind = watchCall
		return c
	}
	b, ok := jsonString(bundleRaw)
	if !ok || !filepath.IsAbs(b) || filepath.Clean(b) != b || len(b) > 1024 {
		c.kind, c.why = refuseCall, "bundle: a clean absolute path of at most 1024 bytes"
		return c
	}
	c.kind, c.bundle = pushCall, b
	return c
}

// rewritePush is the call with bundle replaced by bundle_ref, in its
// place; every other member unchanged.
func (c classified) rewritePush(ref string) []byte {
	r, _ := json.Marshal(ref)
	args := make([]member, 0, len(c.args))
	for _, m := range c.args {
		if m.name == "bundle" {
			m = member{"bundle_ref", r}
		}
		args = append(args, m)
	}
	params := make([]member, 0, len(c.params))
	for _, m := range c.params {
		if m.name == "arguments" {
			m.raw = encodeObject(args)
		}
		params = append(params, m)
	}
	top := make([]member, 0, len(c.top))
	for _, m := range c.top {
		if m.name == "params" {
			m.raw = encodeObject(params)
		}
		top = append(top, m)
	}
	return append(encodeObject(top), '\n')
}

// gitAnswerLine is a tool result in the service's form, with a's JSON as
// its structured content and its text.
func gitAnswerLine(id string, a any, isError bool) []byte {
	body, _ := json.Marshal(a)
	text, _ := json.Marshal(string(body))
	isErr := "false"
	if isError {
		isErr = "true"
	}
	return []byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"content":[{"type":"text","text":` + string(text) +
		`}],"structuredContent":` + string(body) + `,"isError":` + isErr + "}}\n")
}

// refusedLine answers a call the stub refuses, as the service answers
// bad_request.
func refusedLine(id, why string) []byte {
	return gitAnswerLine(id, map[string]string{"status": "error", "code": "bad_request",
		"message": "The request is not valid: " + why + "."}, true)
}

// gitStub is one stub session's git part.
type gitStub struct {
	// dialFile opens the channel's file operation.
	dialFile func(ctx context.Context) (io.ReadWriteCloser, error)
	// dir is where fetched bundles are written: a folder of the member's.
	dir string

	toService, toClient *lineWriter

	mu      sync.Mutex
	watched map[string]bool // ids whose answer may name a bundle
	listing map[string]bool // ids of tools/list calls, whose answer says if the tool is offered
	offered bool            // the service listed leash.git_transfer
	// upMu orders an upload's end against a cancel: an upload leaves
	// uploads, and its call is sent, under upMu, so a cancel either ends
	// it before its call is sent or is passed on after it.
	upMu    sync.Mutex
	uploads map[string]context.CancelFunc // by id
	wg      sync.WaitGroup
}

// lineWriter writes whole lines, one at a time. A line over maxStubLine
// is written in parts (part), and holds the writer from its first part
// to its last, so no other line comes between them. On the channel
// (stall), each write must be taken within filexfer.Stall.
type lineWriter struct {
	mu      sync.Mutex
	w       io.Writer
	stall   bool
	holding bool // by part, between a long line's first part and its last
}

func (l *lineWriter) write(b []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.put(b)
}

// part writes one part of a long line; last ends the line. The writer is
// held from the first part until the last, or until a write fails.
func (l *lineWriter) part(b []byte, last bool) error {
	if !l.holding {
		l.mu.Lock()
		l.holding = true
	}
	err := l.put(b)
	if last || err != nil {
		l.holding = false
		l.mu.Unlock()
	}
	return err
}

func (l *lineWriter) put(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	if wd, ok := l.w.(interface{ SetWriteDeadline(time.Time) error }); ok && l.stall {
		_ = wd.SetWriteDeadline(time.Now().Add(filexfer.Stall))
	}
	_, err := l.w.Write(b)
	return err
}

// stallConn is a file operation's connection whose every read and write
// must make progress within filexfer.Stall, where it can set deadlines.
type stallConn struct{ io.ReadWriteCloser }

func (c stallConn) Read(p []byte) (int, error) {
	if d, ok := c.ReadWriteCloser.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = d.SetReadDeadline(time.Now().Add(filexfer.Stall))
	}
	return c.ReadWriteCloser.Read(p)
}

func (c stallConn) Write(p []byte) (int, error) {
	if d, ok := c.ReadWriteCloser.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(filexfer.Stall))
	}
	return c.ReadWriteCloser.Write(p)
}

func newGitStub(dialFile func(ctx context.Context) (io.ReadWriteCloser, error), dir string, service, client io.Writer) *gitStub {
	return &gitStub{dialFile: dialFile, dir: dir, toService: &lineWriter{w: service, stall: true}, toClient: &lineWriter{w: client},
		uploads: map[string]context.CancelFunc{}, watched: map[string]bool{}, listing: map[string]bool{}}
}

// readLines calls line for each line of r (with its newline, if it
// has one) up to maxStubLine bytes; a longer line goes to long in parts,
// unread, last true with its last part (which may be empty). It returns
// when r ends (io.EOF) or a call fails.
func readLines(r io.Reader, line func([]byte) error, long func(b []byte, last bool) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var cur []byte
	tooLong := false
	for {
		b, err := br.ReadSlice('\n')
		end := !errors.Is(err, bufio.ErrBufferFull)
		switch {
		case tooLong:
			if e := long(b, end); e != nil {
				return e
			}
		case len(cur)+len(b) > maxStubLine:
			tooLong = true
			if e := long(append(cur, b...), end); e != nil {
				return e
			}
			cur = cur[:0]
		default:
			cur = append(cur, b...)
		}
		if !end {
			continue
		}
		if !tooLong && len(cur) > 0 {
			if e := line(cur); e != nil {
				return e
			}
		}
		cur, tooLong = cur[:0], false
		if err != nil {
			return err
		}
	}
}

// fromClient takes the client's lines to the service until in ends.
func (g *gitStub) fromClient(ctx context.Context, in io.Reader) error {
	return readLines(in, func(b []byte) error {
		c := classify(b)
		if (c.kind == refuseCall || c.kind == pushCall) && !g.isOffered() {
			// Transfers are off: the call passes as it is, and the
			// service answers that it has no such tool.
			c.kind = passLine
		}
		switch c.kind {
		case refuseCall:
			return g.toClient.write(refusedLine(c.id, c.why))
		case pushCall:
			g.startUpload(ctx, c)
			return nil
		case watchCall:
			g.mu.Lock()
			g.watched[c.id] = true
			g.mu.Unlock()
		case listCall:
			g.mu.Lock()
			g.listing[c.id] = true
			g.mu.Unlock()
		case cancelNote:
			g.upMu.Lock()
			cancel := g.uploads[c.id]
			if cancel != nil {
				// The call never reached the service and now never will:
				// nothing more is sent for it, and no answer is owed.
				delete(g.uploads, c.id)
				cancel()
			}
			g.upMu.Unlock()
			if cancel != nil {
				return nil
			}
		}
		return g.toService.write(b)
	}, g.toService.part)
}

func (g *gitStub) isOffered() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.offered
}

// startUpload sends the push's bundle without holding up other lines,
// then the call with its reference. A cancel, or the session's end,
// ends the upload, and the call is not sent.
func (g *gitStub) startUpload(ctx context.Context, c classified) {
	uctx, cancel := context.WithCancel(ctx)
	g.upMu.Lock()
	if old := g.uploads[c.id]; old != nil {
		g.upMu.Unlock()
		cancel()
		_ = g.toClient.write(refusedLine(c.id, "a call with this id is still being sent"))
		return
	}
	g.uploads[c.id] = cancel
	g.upMu.Unlock()
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer cancel()
		ref, code, why := g.upload(uctx, c.bundle)
		// The upload leaves the map, and its call is sent, under upMu:
		// a cancel taken before this ended it (nothing is sent); one
		// after is passed on to the service, after the call.
		g.upMu.Lock()
		defer g.upMu.Unlock()
		if uctx.Err() != nil {
			// Canceled: the call is not sent. A bundle the service
			// took already is not dropped from here (the file channel
			// has no request for that); the service removes it at its
			// deadline (filexfer.TTL), and nobody can take it before:
			// only a call naming its reference could.
			return
		}
		delete(g.uploads, c.id)
		if ref == "" {
			_ = g.toClient.write(gitAnswerLine(c.id, mcp.GitAnswer{Op: "push", Error: code, Reason: why}, false))
			return
		}
		_ = g.toService.write(c.rewritePush(ref))
	}()
}

// upload sends the file at path and answers its reference, or a code
// and reason: bad_bundle or too_large for the file itself, and
// bundle_not_sent when it could not be handed to the service (no room,
// too many files, the channel), before the vault is asked (chosen; not
// in the spec).
func (g *gitStub) upload(ctx context.Context, path string) (ref, code, why string) {
	f, err := openBundle(path)
	var form errBundleForm
	switch {
	case errors.As(err, &form):
		return "", "bad_bundle", string(form)
	case err != nil:
		return "", "bad_bundle", "the bundle can't be opened"
	}
	defer f.Close()
	fi, err := f.Stat()
	switch {
	case err != nil || !fi.Mode().IsRegular():
		return "", "bad_bundle", "the bundle is not a regular file"
	case fi.Size() == 0:
		return "", "bad_bundle", "the bundle is empty"
	case fi.Size() > filexfer.MaxBundle:
		return "", "too_large", "the bundle is over 256 MiB"
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, fi.Size()+1)); err != nil || n != fi.Size() {
		return "", "bad_bundle", "the bundle changed while it was read"
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", "bad_bundle", "the bundle can't be read"
	}
	conn, err := g.dialFile(ctx)
	if err != nil {
		return "", codeNotSent, "the bundle could not be handed to the connector service: nothing was asked or sent"
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	ref, err = filexfer.Upload(stallConn{conn}, fi.Size(), sum, f)
	var re *filexfer.RefusedError
	switch {
	case err == nil:
		return ref, "", ""
	case errors.As(err, &re) && re.Code == filexfer.ErrMismatch.Error():
		return "", "bad_bundle", "the bundle changed while it was sent"
	case errors.As(err, &re) && re.Code == filexfer.ErrTooLarge.Error():
		return "", "too_large", "the bundle is over 256 MiB"
	case errors.As(err, &re):
		return "", codeNotSent, "the connector service did not take the bundle (" + re.Code + "): nothing was asked or sent"
	}
	return "", codeNotSent, "the bundle could not be handed to the connector service: nothing was asked or sent"
}

// errBundleForm is why a bundle's path or file is refused, in words for
// the agent.
type errBundleForm string

func (e errBundleForm) Error() string { return string(e) }

// isRef reports whether ref is a store reference: 32 lowercase hex
// digits.
func isRef(ref string) bool {
	if len(ref) != 32 {
		return false
	}
	for i := 0; i < len(ref); i++ {
		if c := ref[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Fetched bundles the stub keeps: a bundle is the agent's for a day
// (bundleKept), then removed at a stub's start; a part file not written
// for partUnused is a download no longer under way (a download writes
// within the store's stall limit), removed then too (chosen; not in the
// spec).
var (
	bundleKept = 24 * time.Hour
	partUnused = 10 * filexfer.Stall
)

// tidy removes, from g.dir, fetched bundles older than bundleKept and
// part files not written for partUnused. Only regular files named as
// the stub names them (<ref>.bundle, <ref>.bundle.<tag>.part, and
// <ref>.bundle.part, an older stub's) are touched; what can't be removed
// (a file another stub is writing) is left.
func (g *gitStub) tidy(now time.Time) { g.tidyFiles(now, true) }

// isPartName reports whether name is a part file's, as this stub or an
// older one names them.
func isPartName(name string) bool {
	if ref, ok := strings.CutSuffix(name, ".bundle.part"); ok {
		return isRef(ref)
	}
	rest, ok := strings.CutSuffix(name, ".part")
	if !ok || len(rest) != 32+len(".bundle.")+2*partTagBytes {
		return false
	}
	tag, ok := strings.CutPrefix(rest[32:], ".bundle.")
	return ok && isRef(rest[:32]) && isHex(tag)
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return s != ""
}

// tidyFiles is tidy; with bundles false, only part files go (before a
// download, so that a bundle the agent has is never removed by it).
func (g *gitStub) tidyFiles(now time.Time, bundles bool) {
	if g.dir == "" {
		return
	}
	ents, err := os.ReadDir(g.dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		var age time.Duration
		switch {
		case isPartName(name):
			age = partUnused
		case bundles && strings.HasSuffix(name, ".bundle") && isRef(strings.TrimSuffix(name, ".bundle")):
			age = bundleKept
		default:
			continue
		}
		fi, err := e.Info() // not following a link
		if err != nil || !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) < age {
			continue
		}
		_ = os.Remove(filepath.Join(g.dir, name))
	}
}

// fromService takes the service's lines to the client until conn ends.
// An answer to a watched call that names a bundle by reference is held
// while the bundle is taken, without holding up other lines.
func (g *gitStub) fromService(ctx context.Context, conn io.Reader) error {
	return readLines(conn, func(b []byte) error {
		top, ok := members(b)
		if !ok {
			return g.toClient.write(b)
		}
		idRaw, _ := get(top, "id")
		id := compactID(idRaw)
		g.mu.Lock()
		watched := id != "" && g.watched[id]
		delete(g.watched, id)
		if id != "" && g.listing[id] {
			delete(g.listing, id)
			if listsGitTool(top) {
				g.offered = true
			}
		}
		g.mu.Unlock()
		if !watched {
			return g.toClient.write(b)
		}
		a, isErr, ok := gitAnswerIn(top)
		if !ok || a.BundleRef == "" {
			return g.toClient.write(b)
		}
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			_ = g.toClient.write(gitAnswerLine(id, g.download(ctx, a), isErr))
		}()
		return nil
	}, g.toClient.part)
}

// listsGitTool reports whether a tools/list answer lists
// leash.git_transfer.
func listsGitTool(top []member) bool {
	res, _ := get(top, "result")
	var r struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if json.Unmarshal(res, &r) != nil {
		return false
	}
	for _, t := range r.Tools {
		if t.Name == mcp.ToolGitTransfer {
			return true
		}
	}
	return false
}

// gitAnswerIn reads a tool result's structured content as a git answer.
func gitAnswerIn(top []member) (mcp.GitAnswer, bool, bool) {
	var a mcp.GitAnswer
	res, _ := get(top, "result")
	rm, ok := members(res)
	if !ok {
		return a, false, false
	}
	sc, _ := get(rm, "structuredContent")
	isErr, _ := get(rm, "isError")
	d := json.NewDecoder(bytes.NewReader(sc))
	d.DisallowUnknownFields()
	if d.Decode(&a) != nil || a.Op != "fetch" {
		return a, false, false
	}
	return a, string(isErr) == "true", true
}

// download takes the answer's bundle into g.dir and answers with its
// path. The file is kept only if its length and SHA-256 match the
// service's; on any failure the answer is ok false, bundle_missing, with
// tip, and says that the server was reached, nothing changed there, and
// a fetch again will do (the lead's answer; AGENT-PLAN §4.9 to follow).
func (g *gitStub) download(ctx context.Context, a mcp.GitAnswer) mcp.GitAnswer {
	ref := a.BundleRef
	a.BundleRef = ""
	missing := func(why string) mcp.GitAnswer {
		a.OK, a.Bundle, a.Error = false, "", "bundle_missing"
		a.Reason = "the server was reached and nothing was changed there; tip is the branch's tip, but the bundle could not be handed over (" + why + "): fetch again"
		return a
	}
	if !isRef(ref) {
		return missing("the reference is not in its form")
	}
	if err := os.MkdirAll(g.dir, 0o700); err != nil {
		return missing("its folder can't be made")
	}
	// Part files a stopped download left go once they are old enough
	// that no download can still be writing them.
	g.tidyFiles(time.Now(), false)
	final := filepath.Join(g.dir, ref+".bundle")
	// A part file of its own: one left by a stopped stub, or another
	// download of the same bundle under way, is never in the way.
	var tag [partTagBytes]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return missing("the file can't be named")
	}
	part := final + "." + hex.EncodeToString(tag[:]) + ".part"
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return missing("the file can't be made")
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(part)
		}
	}()
	conn, err := g.dialFile(ctx)
	if err != nil {
		return missing("the connector service's channel can't be opened")
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	// The bytes written are the ones Fetch checked against the service's
	// length and SHA-256: their own sum is the service's.
	h := sha256.New()
	n, err := filexfer.Fetch(stallConn{conn}, ref, filexfer.MaxBundle, io.MultiWriter(f, h))
	if err != nil {
		return missing(fmt.Sprintf("%v", err))
	}
	if err := f.Close(); err != nil {
		return missing("the file can't be written")
	}
	ok = true
	defer os.Remove(part)
	// The file is put in place under its final name only if that name is
	// free (placeBundle): a file already there is never replaced (the
	// agent, or git, may have it open). One there already is answered
	// only if it is this bundle, byte for byte, with one name. One
	// found with two names may be another download of it still putting
	// it in place (elsewhere than Windows), so only such a file is
	// looked at again, for a short while (placeLooks).
	switch err := placeBundle(part, final); {
	case err == nil:
	case errors.Is(err, fs.ErrExist):
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		for i := 0; ; i++ {
			same, twoNames := sameBundle(final, n, sum)
			if same {
				break
			}
			if !twoNames || i == placeLooks || ctx.Err() != nil {
				return missing("another file has its name")
			}
			time.Sleep(placeWait)
		}
	default:
		return missing("the file can't be put in place")
	}
	a.Bundle = final
	return a
}

// placeLooks and placeWait: how often, and how far apart, a download
// whose bundle's name is taken looks again at the file there before it
// is answered as another file (chosen; not in the spec).
const (
	placeLooks = 10
	placeWait  = 20 * time.Millisecond
)

// partTagBytes: the random part of a part file's name.
const partTagBytes = 8

// sameBundle reports whether the file at path is the bundle of length n
// and SHA-256 sum: read through a handle opened as openBundle opens a
// push's bundle (the file itself, never a link it names; a regular file
// with one name, on a local drive).
func sameBundle(path string, n int64, sum [32]byte) (same, twoNames bool) {
	f, err := openBundle(path)
	if err != nil {
		return false, errors.Is(err, errMoreNames)
	}
	defer f.Close()
	h := sha256.New()
	m, err := io.Copy(h, io.LimitReader(f, n+1))
	if err != nil || m != n {
		return false, false
	}
	var got [32]byte
	copy(got[:], h.Sum(nil))
	return got == sum, false
}

// errMoreNames: the file has more than one name (a hard link).
var errMoreNames = errBundleForm("the bundle has more than one name (a hard link); give a file of its own")
