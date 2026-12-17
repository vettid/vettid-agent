//go:build linux

package runhelper

import (
	"context"
	"os"
	"testing"
	"time"
)

// serve starts the helper's side of one connection on a socket pair and
// returns the connector's end with the two slot messages read.
func serve(t *testing.T, h *Helper) *Conn {
	t.Helper()
	a, b := connPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.serveConn(ctx, NewConn(a)); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	c := NewConn(b)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for i := 0; i < 2; i++ {
		if m, _, err := c.Read(); err != nil || m.Type != TypeSlot {
			t.Fatalf("slot message %d: %+v %v", i, m, err)
		}
	}
	return c
}

// readUntil reads messages until one of the type, or fails.
func readUntil(t *testing.T, c *Conn, typ string) []Message {
	t.Helper()
	var seen []Message
	for {
		m, fs, err := c.Read()
		closeAll(fs)
		if err != nil {
			t.Fatalf("waiting for %s after %+v: %v", typ, seen, err)
		}
		seen = append(seen, m)
		if m.Type == typ {
			return seen
		}
	}
}

func testHelper(t *testing.T) *Helper {
	c1 := testCleaner(t, uint32(os.Getuid()))
	c2 := testCleaner(t, uint32(os.Getuid()))
	h := New(Config{Cleaners: [2]*Cleaner{c1, c2}})
	return h
}

// A start refused before admission (wrong descriptors, a busy slot, a slot
// out of use) is answered with its error and then with `ended`, clean, so
// the connector's wait for the run's end finishes and it can return the
// reason.
func TestRefusedStartsEndTheRun(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	kernelRelease = func() string { return "6.1.0" } // before F_SEAL_EXEC
	h := testHelper(t)
	h.slots[0].busy = true // slot 1 busy
	h.slots[1].reasons = []string{ReasonKeys}
	h.cfg.Cleaners[1].Keys = func() bool { return false } // and slot 2 stays out of use
	c := serve(t, h)
	for _, tc := range []struct {
		name string
		slot int
		code string
	}{{"no descriptors", 0, CodeBadDescriptors}, {"busy slot", 1, CodeBadSlot}, {"slot out of use", 2, CodeSlotOutOfUse}} {
		id, _ := NewRunID()
		m := goodStart()
		m.Run = id
		cwd := "/var/lib/vettid-agent-run/work/" + "1-" + id + "/work"
		m.Cwd = &cwd
		m.SecretFile = false
		files := append([]*os.File{memfd(t, elf, fourSeals)}, pipeFiles(t, 3)...)
		if tc.slot == 0 {
			m.Slot = 2
			files = files[:1] // the streams are missing
		} else {
			m.Slot = tc.slot
		}
		if err := c.Send(m, files...); err != nil {
			t.Fatal(err)
		}
		seen := readUntil(t, c, TypeEnded)
		if len(seen) != 2 || seen[0].Type != TypeError || seen[0].ErrorCode() != tc.code || seen[0].Run != id ||
			seen[1].Run != id || seen[1].Clean == nil || !*seen[1].Clean {
			t.Errorf("%s: %+v", tc.name, seen)
		}
	}
}

// A message for a run that has ended or never was is answered bad_run and
// the connection stays open.
func TestLateMessageForAnEndedRunIsBadRun(t *testing.T) {
	h := testHelper(t)
	c := serve(t, h)
	for _, typ := range []string{TypeGo, TypeRefuse, TypeTerminate, TypeCollected} {
		id, _ := NewRunID()
		m := Message{Type: typ, Run: id}
		if typ == TypeGo {
			m.Final = "/x"
		}
		if err := c.Send(m); err != nil {
			t.Fatal(err)
		}
		got, _, err := c.Read()
		if err != nil || got.Type != TypeError || got.ErrorCode() != CodeBadRun {
			t.Errorf("%s: %+v %v", typ, got, err)
		}
	}
}
