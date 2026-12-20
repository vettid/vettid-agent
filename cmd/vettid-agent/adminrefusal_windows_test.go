//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
)

// TestHostAdminRefusalEndsRuns: on Windows the channel finds the member
// an administrator at its admission, and the service's own OnRefused
// (onRefused) tells the host. A real pipe, with this test's account as
// the member, refuses its tools; the host then ends the member's runs
// in flight and closes the kept link. Skipped where this account does
// not hold Administrators (CI's runner account does).
func TestHostAdminRefusalEndsRuns(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := u.User.Sid.String()
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	pipe := "vettid-agent-admintest-" + hex.EncodeToString(b)
	seen := make(chan struct{}, 1)
	var aborts atomic.Int32
	lh := startLinkHost(t, 1, func(h *serviceHost) {
		h.MemberAdminSeen = seen
		h.AbortRuns = func() func() { aborts.Add(1); return func() {} }
	})
	lh.stubAs(t, memberA) // a link whose runs keep something
	if lh.current() == nil {
		t.Fatal("no kept link")
	}
	l, err := channel.Listen(channel.ListenConfig{Pipe: pipe, Owner: me, Member: me, Version: readVersion().Version,
		OnRefused: onRefused(slog.New(slog.NewTextHandler(io.Discard, nil)), seen)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := l.Accept(ctx)
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
	defer dcancel()
	conn, err := channel.Dial(dctx, channel.DialConfig{Pipe: pipe, Service: me, Op: channel.OpMCP, Version: readVersion().Version})
	if err == nil {
		conn.Close()
		t.Skip("this account does not hold Administrators: its tools are not refused")
	}
	if !errors.Is(err, channel.ErrMemberIsAdmin) {
		t.Fatalf("tools for an administrator member: %v, want ErrMemberIsAdmin", err)
	}
	waitLink(t, "the kept link outlived the channel's refusal", func() bool { return lh.current() == nil })
	if n := aborts.Load(); n != 1 {
		t.Fatalf("runs aborted %d times", n)
	}
	_, runs := lh.links()
	if closed, _ := runs[0].state(); closed != 1 {
		t.Fatalf("runs closed %d times", closed)
	}
}

// TestOnRefusedTellsOnlyAdmin: onRefused tells the host of a refusal
// that found the member an administrator, and of no other; it never
// blocks, however many come.
func TestOnRefusedTellsOnlyAdmin(t *testing.T) {
	seen := make(chan struct{}, 1)
	f := onRefused(slog.New(slog.NewTextHandler(io.Discard, nil)), seen)
	for _, err := range []error{channel.ErrNotAllowed, channel.ErrVersionsDiffer, channel.ErrElevationUnproven, channel.ErrInUse} {
		f(channel.OpMCP, err)
	}
	select {
	case <-seen:
		t.Fatal("told of a refusal that is not the member's administrator finding")
	default:
	}
	done := make(chan struct{})
	go func() {
		for range 3 {
			f(channel.OpMCP, channel.ErrMemberIsAdmin)
		}
		f(channel.OpPair, channel.ErrMemberIsAdmin)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("onRefused blocked")
	}
	select {
	case <-seen:
	default:
		t.Fatal("not told of the administrator finding")
	}
}
