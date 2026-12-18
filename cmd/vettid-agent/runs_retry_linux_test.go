//go:build linux && runtest

package main

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// fakeHelper is the helper's end of a connection: it tells both slots clean.
func fakeHelper(t *testing.T) (*runhelper.Client, *runhelper.Conn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "sp")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	a, b := mk(fds[0]), mk(fds[1])
	t.Cleanup(func() { a.Close(); b.Close() })
	peer := runhelper.NewConn(b)
	clean := true
	for i := 1; i <= 2; i++ {
		if err := peer.Send(runhelper.Message{Type: runhelper.TypeSlot, Slot: i, Clean: &clean}); err != nil {
			t.Fatal(err)
		}
	}
	cl, err := runhelper.NewClientOn(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	return cl, peer
}

// A helper that ended its runs for a hidden path closes its connection a
// moment after `ended`; a request that finds the connection closed (its send
// fails once the connection is known to be closed) goes once to a fresh
// helper, whose answer is the run's (AGENT-LINUX-CHECKER §8).
func TestStartRetriesOnAFreshHelperAfterTheOldOneClosed(t *testing.T) {
	lr := newLinuxRuns("work", channel.ServiceConfig{}, newAccountsState("work", nil), nopLog{})
	self, _ := os.Executable()
	lr.resolve = func(string, string) (string, error) { return self, nil }
	lr.limit = func(string) bool { return false }
	var connects int
	var second *runhelper.Conn
	lr.connect = func(context.Context, string) (*runhelper.Client, error) {
		connects++
		cl, peer := fakeHelper(t)
		if connects == 1 {
			// The old helper: gone as the connector gets it.
			peer.Close()
			for i := 0; i < 200 && cl.Alive(); i++ {
				time.Sleep(10 * time.Millisecond)
			}
			return cl, nil
		}
		second = peer
		go func() {
			m, files, err := peer.Read()
			if err != nil || m.Type != runhelper.TypeStart {
				return
			}
			for _, f := range files {
				f.Close()
			}
			_ = peer.Send(runhelper.Message{Type: runhelper.TypeError, Run: m.Run, Code: runhelper.CodeWord(runhelper.CodeBadRequest)})
			clean := true
			_ = peer.Send(runhelper.Message{Type: runhelper.TypeEnded, Run: m.Run, Clean: &clean})
		}()
		return cl, nil
	}
	o := lr.startRun(context.Background(), &fakeHolder{}, runRequest{Argv0: "/usr/bin/true"})
	if connects != 2 || second == nil {
		t.Fatalf("connections: %d", connects)
	}
	if o.Started || o.Err == nil || strings.Contains(o.Err.Error(), "could not be sent") {
		t.Errorf("the outcome: %+v", o)
	}
}
