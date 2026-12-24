//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/share"
)

// dialHost makes the client's dial reach th's share op directly (no pipe,
// no hello), and counts the dials.
func dialHost(t *testing.T, th *testHost) *int {
	t.Helper()
	dials := new(int)
	oldRead, oldDial, oldStart, oldRefusal := stubReadPipe, stubDial, stubStartService, stubServiceRefusal
	stubStartService, stubServiceRefusal = nil, nil
	stubReadPipe = func(string) (string, error) { return `\\.\pipe\test`, nil }
	stubDial = func(_ context.Context, cfg channel.DialConfig) (io.ReadWriteCloser, error) {
		*dials++
		if cfg.Op != channel.OpShare {
			t.Errorf("dialed for %q", cfg.Op)
		}
		server, client := net.Pipe()
		th.clients <- &hostConn{rw: server, op: channel.OpShare,
			accept: func() error { return nil }, refuse: func(error) error { return server.Close() },
			close: server.Close, setDeadline: server.SetDeadline}
		return client, nil
	}
	t.Cleanup(func() {
		stubReadPipe, stubDial, stubStartService, stubServiceRefusal = oldRead, oldDial, oldStart, oldRefusal
	})
	return dials
}

// testFolder is a new folder, by its final path.
func testFolder(t *testing.T) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := share.Hold(d, nil)
	var pe *share.PathError
	switch {
	case err == nil:
		f.Close()
		return d
	case errors.As(err, &pe):
		return pe.Final
	}
	t.Fatal(err)
	return ""
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// share --write writes the entries through the folder it holds and the
// service makes the record final; the folder's path sent is its final
// path.
func TestShareWriteEndToEnd(t *testing.T) {
	th := shareHost(t)
	dials := dialHost(t, th)
	dir := testFolder(t)
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", dir, true, false, &out, &errOut); rc != 0 {
		t.Fatalf("share --write: %d %q %q", rc, out.String(), errOut.String())
	}
	if *dials != 1 || !strings.Contains(out.String(), "with write") {
		t.Errorf("dials %d, out %q", *dials, out.String())
	}
	rs := records(t, th)
	if len(rs) != 1 || !strings.EqualFold(rs[0].Folder, dir) || rs[0].State != share.Final || !rs[0].Write {
		t.Errorf("record: %+v", rs)
	}
	f, err := share.Hold(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a, _ := share.ParseAccounts(testSharePlan.Runners, testSharePlan.Member)
	if got, err := f.Entries(a); err != nil || got != share.Want(true) {
		t.Errorf("entries: %s %v", got, err)
	}
}

// A read-only share and a removal walk what is inside, which needs the
// backup and restore privileges: without them (not elevated) the client
// says so, tells the service the list was not written, and the record
// stays unfinished (a switch to read-only still says write); elevated,
// both finish.
func TestShareReadOnlyAndRemoveEndToEnd(t *testing.T) {
	th := shareHost(t)
	dialHost(t, th)
	dir := testFolder(t)
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", dir, true, false, &out, &errOut); rc != 0 {
		t.Fatalf("share --write: %d %q", rc, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	rc := shareFolder("p", dir, false, false, &out, &errOut)
	rs := records(t, th)
	if elevated() {
		if rc != 0 || len(rs) != 1 || rs[0].Write || rs[0].State != share.Final {
			t.Errorf("read-only, elevated: %d %+v %q", rc, rs, errOut.String())
		}
	} else if rc != 1 || len(rs) != 1 || !rs[0].Write || rs[0].State != share.Pending || !strings.Contains(out.String(), "unfinished") {
		t.Errorf("read-only, not elevated: %d %+v %q %q", rc, rs, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	rc = shareFolder("p", dir, false, true, &out, &errOut)
	rs = records(t, th)
	if elevated() {
		if rc != 0 || len(rs) != 0 {
			t.Errorf("remove, elevated: %d %+v %q", rc, rs, errOut.String())
		}
	} else if rc != 1 || len(rs) != 1 || rs[0].State != share.Removing || !strings.Contains(out.String(), "being removed") {
		t.Errorf("remove, not elevated: %d %+v %q %q", rc, rs, out.String(), errOut.String())
	}
}

// A folder the client refuses never reaches the service: a link, a
// missing folder (with how to clear its record for --remove).
func TestShareRefusedBeforeTheService(t *testing.T) {
	th := shareHost(t)
	dials := dialHost(t, th)
	dir := testFolder(t)
	link := filepath.Join(filepath.Dir(dir), "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	var out, errOut bytes.Buffer
	if rc := shareFolder("p", link, false, false, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "link") {
		t.Errorf("a junction: %d %q", rc, errOut.String())
	}
	errOut.Reset()
	if rc := shareFolder("p", filepath.Join(dir, "missing"), false, true, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "make an empty folder") {
		t.Errorf("remove, missing: %d %q", rc, errOut.String())
	}
	if *dials != 0 || len(records(t, th)) != 0 {
		t.Errorf("dials %d, records %+v", *dials, records(t, th))
	}
}

// The command's usage: a name and one folder; --write and --remove not
// together.
func TestShareUsage(t *testing.T) {
	for name, args := range map[string][]string{
		"no name":          {`C:\a`},
		"no folder":        {"--name", "p"},
		"two folders":      {"--name", "p", `C:\a`, `C:\b`},
		"write and remove": {"--name", "p", "--write", "--remove", `C:\a`},
		"a bad name":       {"--name", "P!", `C:\a`},
	} {
		var out, errOut bytes.Buffer
		if rc := runShare(args, &out, &errOut); rc != 2 {
			t.Errorf("%s: %d %q", name, rc, errOut.String())
		}
	}
}
