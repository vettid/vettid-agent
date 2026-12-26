package filexfer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newStore(t *testing.T) (*Store, *clock) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "files"))
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)}
	s.now = c.now
	s.minFree = 0 // the tests that count free space set their own
	return s, c
}

func files(t *testing.T, s *Store) []string {
	t.Helper()
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

const alice, bob = "S-1-5-21-1-1001", "S-1-5-21-1-1002"

// TestOpenEmpties: what a stopped service left is removed when the
// store opens, and never handed out.
func TestOpenEmpties(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "files")
	os.MkdirAll(filepath.Join(dir, "sub"), 0o700)
	os.WriteFile(filepath.Join(dir, "0123.up"), []byte("x"), 0o600)
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("left: %v", got)
	}
	if _, err := s.Take("0123", alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("Take of a left file: %v", err)
	}
}

// TestReceiveChecksLengthAndSum: exact bytes give a reference; short,
// long or different bytes are thrown away with no reference.
func TestReceiveChecksLengthAndSum(t *testing.T) {
	s, _ := newStore(t)
	body := []byte(strings.Repeat("bundle bytes ", 1000))
	sum := sha256.Sum256(body)
	ref, err := s.Receive(alice, int64(len(body)), sum, bytes.NewReader(body))
	if err != nil || len(ref) != 32 {
		t.Fatalf("Receive: %q, %v", ref, err)
	}
	tk, err := s.Take(ref, alice)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(tk.Path); !bytes.Equal(got, body) || tk.Size != int64(len(body)) {
		t.Fatalf("the kept file differs")
	}
	tk.Release()
	other := append(bytes.Clone(body[:len(body)-1]), 'X')
	for name, c := range map[string]struct {
		size int64
		r    io.Reader
	}{
		"short":     {int64(len(body)), bytes.NewReader(body[:len(body)-5])},
		"long":      {int64(len(body)) - 3, bytes.NewReader(body)},
		"different": {int64(len(body)), bytes.NewReader(other)},
	} {
		if ref, err := s.Receive(alice, c.size, sum, c.r); err == nil || ref != "" {
			t.Errorf("%s: %q, %v", name, ref, err)
		}
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}
}

// TestReferenceOnceForItsUser: a reference works once, for the user that
// uploaded it; a taken file lives past the TTL until it is released; an
// untaken one is deleted by its timer after the TTL, with no other use
// of the store.
func TestReferenceOnceForItsUser(t *testing.T) {
	s, _ := newStore(t)
	old := TTL
	TTL = 200 * time.Millisecond
	t.Cleanup(func() { TTL = old })
	up := func() string {
		body := []byte("abc")
		ref, err := s.Receive(alice, 3, sha256.Sum256(body), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	ref := up()
	if _, err := s.Take(ref, bob); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("another user: %v", err)
	}
	tk, err := s.Take(ref, alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Take(ref, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("a second take: %v", err)
	}
	ref2 := up()
	time.Sleep(TTL + 300*time.Millisecond)
	if _, err := os.Stat(tk.Path); err != nil {
		t.Fatalf("a taken file was removed: %v", err)
	}
	if got := files(t, s); len(got) != 1 {
		t.Fatalf("the untaken upload is still there past the TTL: %v", got)
	}
	tk.Release()
	if _, err := os.Stat(tk.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("released, still there: %v", err)
	}
	if _, err := s.Take(ref2, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("past the TTL: %v", err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}
	ref3 := up()
	s.Forget(ref3)
	if _, err := s.Take(ref3, alice); !errors.Is(err, ErrUnknownRef) || len(files(t, s)) != 0 {
		t.Fatalf("forgotten: %v, %v", err, files(t, s))
	}
}

// TestLimits: at most MaxPending untaken files each way; the size limit
// and the room are checked before the first byte is read; an upload that
// stalls ends.
func TestLimits(t *testing.T) {
	s, _ := newStore(t)
	body := []byte("abc")
	sum := sha256.Sum256(body)
	for range MaxPending {
		if _, err := s.Receive(alice, 3, sum, bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Receive(bob, 3, sum, bytes.NewReader(body)); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a third: %v", err)
	}
	if _, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), 3); err != nil {
		t.Fatalf("the other direction is counted apart: %v", err)
	}
	s.Clear()

	read := &countReader{r: bytes.NewReader(body)}
	if _, err := s.Receive(alice, MaxBundle+1, sum, read); !errors.Is(err, ErrTooLarge) || read.n != 0 {
		t.Fatalf("over the limit: %v, %d bytes read", err, read.n)
	}
	s.free = func(string) (uint64, error) { return 2, nil }
	if _, err := s.Receive(alice, 3, sum, read); !errors.Is(err, ErrNoRoom) || read.n != 0 {
		t.Fatalf("no room: %v, %d bytes read", err, read.n)
	}
	s.free = freeSpace

	old := Stall
	Stall = 100 * time.Millisecond
	t.Cleanup(func() { Stall = old })
	s.now = time.Now
	a, b := net.Pipe()
	defer a.Close()
	go b.Write(body[:1]) // one byte, then nothing
	start := time.Now()
	if _, err := s.Receive(alice, 3, sum, a); !errors.Is(err, ErrStalled) || time.Since(start) > 5*time.Second {
		t.Fatalf("a stalled upload: %v after %v", err, time.Since(start))
	}
	b.Close()
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}
}

// TestOfferFile: exactly size bytes are kept, in a new file of the
// store's own; a source shorter than size, or one with more after it,
// keeps nothing.
func TestOfferFile(t *testing.T) {
	s, _ := newStore(t)
	body := []byte("fetched bundle")
	for name, tc := range map[string]struct {
		r    io.Reader
		size int64
	}{
		"shorter": {bytes.NewReader(body), int64(len(body)) + 1},
		"longer":  {bytes.NewReader(body), int64(len(body)) - 1},
		"failing": {io.MultiReader(bytes.NewReader(body[:3]), iotest.ErrReader(errors.New("read failed"))), int64(len(body))},
	} {
		if _, err := s.OfferFile(context.Background(), alice, tc.r, tc.size); err == nil {
			t.Errorf("%s: kept", name)
		}
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}
	ref, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Send(ref, alice)
	if err != nil || d.Sum != sha256.Sum256(body) {
		t.Fatalf("Send: %+v %v", d, err)
	}
	d.Close()
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += k
	return k, err
}

// TestDownloadUntilForgotten: an offered file goes to its user, and only
// to it, with its size and SHA-256, as often as asked; it is not bound
// by the TTL or by the count of pending files, and goes at Forget.
func TestDownloadUntilForgotten(t *testing.T) {
	old := TTL
	TTL = 50 * time.Millisecond
	t.Cleanup(func() { TTL = old })
	s, _ := newStore(t)
	body := []byte("fetched bundle")
	ref, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Send(ref, bob); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("another user: %v", err)
	}
	d, err := s.Send(ref, alice)
	if err != nil || d.Size != int64(len(body)) || d.Sum != sha256.Sum256(body) {
		t.Fatalf("Send: %+v, %v", d, err)
	}
	got, _ := io.ReadAll(d)
	d.Close()
	if !bytes.Equal(got, body) {
		t.Fatalf("got %q", got)
	}
	// More offered files than MaxPending, past the TTL: all stay.
	for range MaxPending + 1 {
		if _, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatalf("an offer past MaxPending: %v", err)
		}
	}
	time.Sleep(TTL + 200*time.Millisecond)
	d, err = s.Send(ref, alice)
	if err != nil {
		t.Fatalf("a second download, past the TTL: %v", err)
	}
	got, _ = io.ReadAll(d)
	d.Close()
	if !bytes.Equal(got, body) {
		t.Fatalf("the second download: %q", got)
	}
	if got := files(t, s); len(got) != MaxPending+2 {
		t.Fatalf("files: %v", got)
	}
	s.Forget(ref)
	if _, err := s.Send(ref, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("after Forget: %v", err)
	}
	if got := files(t, s); len(got) != MaxPending+1 {
		t.Fatalf("files after Forget: %v", got)
	}
}

func TestParseSum(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	if got, ok := ParseSum(SumHex(sum)); !ok || got != sum {
		t.Fatal("round trip")
	}
	for _, bad := range []string{"", "00", strings.ToUpper(SumHex(sum)), SumHex(sum) + "00", "zz" + SumHex(sum)[2:]} {
		if _, ok := ParseSum(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestDownloadHeldAcrossForget: a download that has begun keeps its file
// through Forget (a kept answer's expiry): the reader reads it whole. Clear
// (a lost pairing) ends it. Either way no new download starts, and the
// file goes when the reader closes.
func TestDownloadHeldAcrossForget(t *testing.T) {
	for _, how := range []string{"forget", "clear"} {
		s, _ := newStore(t)
		body := bytes.Repeat([]byte("bundle "), 20000)
		ref, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		d, err := s.Send(ref, alice)
		if err != nil {
			t.Fatal(err)
		}
		first := make([]byte, 1000)
		if _, err := io.ReadFull(d, first); err != nil {
			t.Fatal(err)
		}
		if how == "forget" {
			s.Forget(ref)
		} else {
			s.Clear()
		}
		if got := files(t, s); len(got) != 1 {
			t.Fatalf("%s: the file being read was removed: %v", how, got)
		}
		if _, err := s.Send(ref, alice); !errors.Is(err, ErrUnknownRef) {
			t.Fatalf("%s: a new download started: %v", how, err)
		}
		rest, err := io.ReadAll(d)
		switch how {
		case "forget":
			if err != nil || !bytes.Equal(append(first, rest...), body) {
				t.Fatalf("%s: read %d bytes, %v", how, len(first)+len(rest), err)
			}
		case "clear":
			if !errors.Is(err, ErrCleared) || len(rest) != 0 {
				t.Fatalf("%s: read %d more bytes, %v; want ErrCleared", how, len(rest), err)
			}
		}
		d.Close()
		if got := files(t, s); len(got) != 0 {
			t.Fatalf("%s: the file stays after the reader closed: %v", how, got)
		}
	}
}

// TestLateForgetAfterClear: the store outlives a pairing (a lost
// pairing is Clear, never a new Open under a reader). A forget, or a
// reader's close, that comes after Clear, while the next pairing's files
// arrive, touches only its own old file.
func TestLateForgetAfterClear(t *testing.T) {
	s, _ := newStore(t)
	old := []byte("the old pairing's bundle")
	ref, err := s.OfferFile(context.Background(), alice, bytes.NewReader(old), int64(len(old)))
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Send(ref, alice)
	if err != nil {
		t.Fatal(err)
	}
	gone, err := s.OfferFile(context.Background(), alice, bytes.NewReader(old), int64(len(old)))
	if err != nil {
		t.Fatal(err)
	}
	s.Clear()
	body := []byte("the new pairing's bundle")
	newUp, err := s.Receive(bob, int64(len(body)), sha256.Sum256(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	newDown, err := s.OfferFile(context.Background(), bob, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	s.Forget(ref)
	s.Forget(gone)
	if _, err := io.ReadAll(d); !errors.Is(err, ErrCleared) {
		t.Fatalf("the old pairing's download after Clear: %v", err)
	}
	d.Close()
	if got := files(t, s); len(got) != 2 {
		t.Fatalf("files after the late forget and close: %v", got)
	}
	tk, err := s.Take(newUp, bob)
	if err != nil {
		t.Fatalf("the new pairing's upload: %v", err)
	}
	tk.Release()
	d2, err := s.Send(newDown, bob)
	if err != nil {
		t.Fatalf("the new pairing's download: %v", err)
	}
	if got, _ := io.ReadAll(d2); !bytes.Equal(got, body) {
		t.Fatalf("the new pairing's download: %q", got)
	}
	d2.Close()
}

// slowReader gives one byte, then blocks until its deadline (or for
// ever): an upload under way.
type slowReader struct {
	mu       sync.Mutex
	deadline time.Time
	gave     bool
	started  chan struct{}
}

func (r *slowReader) SetReadDeadline(t time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deadline = t
	return nil
}

func (r *slowReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	if !r.gave {
		r.gave = true
		r.mu.Unlock()
		close(r.started)
		p[0] = 'x'
		return 1, nil
	}
	r.mu.Unlock()
	for {
		r.mu.Lock()
		d := r.deadline
		r.mu.Unlock()
		if !d.IsZero() && time.Now().After(d) {
			return 0, os.ErrDeadlineExceeded
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestClearEndsAnUpload: an upload under way when the pairing goes ends
// at once (not after Stall), its file is deleted and no reference is
// given; the next pairing's uploads work.
func TestClearEndsAnUpload(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now // the slow reader's deadline is real time
	r := &slowReader{started: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := s.Receive(alice, 10, sha256.Sum256([]byte("xxxxxxxxxx")), r)
		done <- err
	}()
	<-r.started
	time.Sleep(20 * time.Millisecond)
	s.Clear()
	select {
	case err := <-done:
		if !errors.Is(err, ErrCleared) {
			t.Fatalf("the upload under way: %v, want ErrCleared", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Clear did not end the upload")
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files left: %v", got)
	}
	body := []byte("abc")
	if _, err := s.Receive(alice, 3, sha256.Sum256(body), bytes.NewReader(body)); err != nil {
		t.Fatalf("an upload after Clear: %v", err)
	}
}

// clearAtEnd calls Clear when its reader is read to its end: the bytes
// are whole, the pairing goes before they are published.
type clearAtEnd struct {
	s *Store
	r io.Reader
}

func (c *clearAtEnd) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err == io.EOF || (n > 0 && c.r.(*bytes.Reader).Len() == 0) {
		c.s.Clear()
	}
	return n, err
}

// TestNotPublishedAfterClear: a whole upload or offered file whose
// pairing went before it was published is deleted, never handed out.
func TestNotPublishedAfterClear(t *testing.T) {
	s, _ := newStore(t)
	body := []byte("whole, then cleared")
	if ref, err := s.Receive(alice, int64(len(body)), sha256.Sum256(body), &clearAtEnd{s: s, r: bytes.NewReader(body)}); !errors.Is(err, ErrCleared) {
		t.Fatalf("upload: %q, %v; want ErrCleared", ref, err)
	}
	if ref, err := s.OfferFile(context.Background(), alice, &clearAtEnd{s: s, r: bytes.NewReader(body)}, int64(len(body))); !errors.Is(err, ErrCleared) {
		t.Fatalf("offer: %q, %v; want ErrCleared", ref, err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files left: %v", got)
	}
}

// TestFailedDeleteRetried: a file whose delete failed is deleted at the
// next sweep.
func TestFailedDeleteRetried(t *testing.T) {
	s, _ := newStore(t)
	old := RetryEvery
	RetryEvery = 20 * time.Millisecond
	t.Cleanup(func() { RetryEvery = old })
	var mu sync.Mutex
	fails := 3
	s.remove = func(p string) error {
		mu.Lock()
		defer mu.Unlock()
		if fails > 0 {
			fails--
			return errors.New("held open")
		}
		return os.Remove(p)
	}
	body := []byte("abc")
	ref, err := s.Receive(alice, 3, sha256.Sum256(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	s.Forget(ref)
	if got := files(t, s); len(got) != 1 {
		t.Fatalf("the failed delete: %v", got)
	}
	// No other store call: the store's own timer tries again, as often as
	// the delete fails.
	for end := time.Now().Add(5 * time.Second); len(files(t, s)) != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not tried again while idle: %v", files(t, s))
		}
	}
	s.mu.Lock()
	left, timer := len(s.retry), s.retryTimer
	s.mu.Unlock()
	if left != 0 || timer != nil {
		t.Fatalf("after the delete: %d left, timer %v", left, timer != nil)
	}
}

// clockReader gives one byte a read and moves the clock on by step, or
// by the next of steps while any is left.
type clockReader struct {
	c         *clock
	step      time.Duration
	steps     []time.Duration
	deadlines []time.Time
	reads     int
}

func (r *clockReader) Read(p []byte) (int, error) {
	r.reads++
	step := r.step
	if len(r.steps) > 0 {
		step, r.steps = r.steps[0], r.steps[1:]
	}
	r.c.t = r.c.t.Add(step)
	p[0] = 'x'
	return 1, nil
}

func (r *clockReader) SetReadDeadline(d time.Time) error {
	r.deadlines = append(r.deadlines, d)
	return nil
}

// TestUploadExpiresFromReservation: an upload that keeps sending, each
// read well within Stall, must still be whole within TTL of its
// reservation: past it, it is refused and nothing is kept; no read's
// deadline goes past it. Its last byte arriving at it is refused too.
func TestUploadExpiresFromReservation(t *testing.T) {
	s, c := newStore(t)
	start := c.t
	r := &clockReader{c: c, step: TTL / 4}
	body := bytes.Repeat([]byte("x"), 10)
	if ref, err := s.Receive(alice, 10, sha256.Sum256(body), r); !errors.Is(err, ErrExpired) {
		t.Fatalf("an upload past its deadline: %q, %v", ref, err)
	}
	// It stops there, not at the end of the upload.
	if r.reads != 4 {
		t.Fatalf("%d reads; want it stopped after the 4th, at its deadline", r.reads)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("left: %v", got)
	}
	for _, d := range r.deadlines {
		if d.After(start.Add(TTL)) {
			t.Fatalf("a read's deadline %v is past the reservation's %v", d, start.Add(TTL))
		}
	}
	// 30 seconds before the deadline, a read may wait only until it,
	// not a whole Stall.
	r = &clockReader{c: c, steps: []time.Duration{TTL - 30*time.Second}, step: time.Minute}
	start = c.t
	if ref, err := s.Receive(alice, 10, sha256.Sum256(body), r); !errors.Is(err, ErrExpired) {
		t.Fatalf("an upload past its deadline: %q, %v", ref, err)
	}
	if len(r.deadlines) < 2 || !r.deadlines[0].Equal(start.Add(Stall)) || !r.deadlines[1].Equal(start.Add(TTL)) {
		t.Fatalf("the deadlines: %v (reserved at %v)", r.deadlines, start)
	}
	// One byte, read exactly as the deadline comes.
	r = &clockReader{c: c, step: TTL}
	if ref, err := s.Receive(alice, 1, sha256.Sum256([]byte("x")), r); !errors.Is(err, ErrExpired) {
		t.Fatalf("the last byte at the deadline: %q, %v", ref, err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("left: %v", got)
	}
}

// TestUploadRemovedAtItsDeadline: a whole upload not taken goes TTL
// after its reservation, not TTL after it was whole.
func TestUploadRemovedAtItsDeadline(t *testing.T) {
	s, c := newStore(t)
	old := TTL
	TTL = time.Hour
	t.Cleanup(func() { TTL = old })
	// The upload takes all but 50ms of the hour.
	r := &clockReader{c: c, step: TTL - 50*time.Millisecond}
	ref, err := s.Receive(alice, 1, sha256.Sum256([]byte("x")), r)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); len(files(t, s)) != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still there long after its deadline: %v", files(t, s))
		}
	}
	if _, err := s.Take(ref, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("taken after its deadline: %v", err)
	}
}

// failAtEnd gives its bytes, then fails instead of ending.
type failAtEnd struct {
	r *bytes.Reader
}

func (f *failAtEnd) Read(p []byte) (int, error) {
	if f.r.Len() == 0 {
		return 0, errors.New("the disk failed")
	}
	return f.r.Read(p)
}

// TestOfferFileLastRead: a read that fails after the last byte (where
// the end should be) keeps nothing, and its error is the answer.
func TestOfferFileLastRead(t *testing.T) {
	s, _ := newStore(t)
	body := []byte("fetched")
	ref, err := s.OfferFile(context.Background(), alice, &failAtEnd{r: bytes.NewReader(body)}, int64(len(body)))
	if err == nil || err.Error() != "the disk failed" {
		t.Fatalf("%q, %v", ref, err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("left: %v", got)
	}
}

// TestOfferFileCanceledAtPublication: a cancel that comes after the last
// byte, just before the file is published, keeps nothing.
func TestOfferFileCanceledAtPublication(t *testing.T) {
	s, _ := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.beforePublish = func(string) { cancel() }
	body := []byte("fetched")
	ref, err := s.OfferFile(ctx, alice, bytes.NewReader(body), int64(len(body)))
	if !errors.Is(err, context.Canceled) || ref != "" {
		t.Fatalf("%q, %v", ref, err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("left: %v", got)
	}
	s.mu.Lock()
	n := len(s.files)
	s.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d entries left", n)
	}
}

// TestReservedTogether: the bytes of the uploads under way count
// against the free space together.
func TestReservedTogether(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now // the slow reader's deadline is real time
	s.free = func(string) (uint64, error) { return 100, nil }
	r := &slowReader{started: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := s.Receive(alice, 60, sha256.Sum256(nil), r)
		done <- err
	}()
	<-r.started
	body := bytes.Repeat([]byte("y"), 60)
	if _, err := s.Receive(alice, 60, sha256.Sum256(body), bytes.NewReader(body)); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("a second 60 of 100 while the first is under way: %v, want ErrNoRoom", err)
	}
	if _, err := s.Receive(alice, 40, sha256.Sum256(body[:40]), bytes.NewReader(body[:40])); err != nil {
		t.Fatalf("40 of the 40 left: %v", err)
	}
	s.Clear()
	<-done
}

// TestDiscard: a request refused before it took its upload discards it,
// only its own user's and only untaken.
func TestDiscard(t *testing.T) {
	s, _ := newStore(t)
	body := []byte("abc")
	ref, _ := s.Receive(alice, 3, sha256.Sum256(body), bytes.NewReader(body))
	s.Discard(ref, bob)
	if got := files(t, s); len(got) != 1 {
		t.Fatalf("another user discarded it: %v", got)
	}
	s.Discard(ref, alice)
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("not discarded: %v", got)
	}
	ref, _ = s.Receive(alice, 3, sha256.Sum256(body), bytes.NewReader(body))
	tk, err := s.Take(ref, alice)
	if err != nil {
		t.Fatal(err)
	}
	s.Discard(ref, alice)
	if _, err := os.Stat(tk.Path); err != nil {
		t.Fatalf("a taken upload was discarded: %v", err)
	}
	tk.Release()
}

// TestOfferFileStops: an offer stops with its context; nothing is kept.
func TestOfferFileStops(t *testing.T) {
	s, _ := newStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body := []byte("abc")
	if _, err := s.OfferFile(ctx, alice, bytes.NewReader(body), 3); !errors.Is(err, context.Canceled) {
		t.Fatalf("a stopped offer: %v", err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files left: %v", got)
	}
}

// TestDirection: an upload is only taken, never sent; a download only
// sent, never taken.
func TestDirection(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now
	body := []byte("a bundle")
	up, err := s.Receive(alice, int64(len(body)), sha256.Sum256(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Send(up, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("an upload sent: %v", err)
	}
	down, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Take(down, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("a download taken: %v", err)
	}
	tk, err := s.Take(up, alice)
	if err != nil {
		t.Fatal(err)
	}
	tk.Release()
	d, err := s.Send(down, alice)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
}

// TestPublishChecks: a whole file is published only if its entry is
// still there, of this generation, and its operation not ended: an
// entry removed, or a Clear, between the last byte and the publication
// leaves nothing usable and no file, for an upload and a fetched bundle.
func TestPublishChecks(t *testing.T) {
	body := []byte("whole, then gone")
	for _, how := range []string{"entry removed", "cleared"} {
		for _, dir := range []string{"upload", "offer"} {
			s, _ := newStore(t)
			s.now = time.Now
			s.beforePublish = func(ref string) {
				if how == "cleared" {
					s.Clear()
					return
				}
				s.mu.Lock()
				if e := s.files[ref]; e != nil {
					s.removeLocked(ref, e)
				}
				s.mu.Unlock()
			}
			var ref string
			var err error
			if dir == "upload" {
				ref, err = s.Receive(alice, int64(len(body)), sha256.Sum256(body), bytes.NewReader(body))
			} else {
				ref, err = s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body)))
			}
			if !errors.Is(err, ErrCleared) || ref != "" {
				t.Fatalf("%s, %s: %q, %v; want ErrCleared", how, dir, ref, err)
			}
			if got := files(t, s); len(got) != 0 {
				t.Fatalf("%s, %s: files left: %v", how, dir, got)
			}
		}
	}
}

// TestServeForAnOldGeneration: a channel admitted before a Clear gets
// cleared for an upload (no byte read, no file made) and for a download
// of a file offered after the Clear; one of the new generation works.
func TestServeForAnOldGeneration(t *testing.T) {
	s, _ := newStore(t)
	s.now = time.Now
	old := s.Gen()
	s.Clear()
	body := []byte("fetched")
	ref, err := s.OfferFile(context.Background(), alice, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	for name, req := range map[string]string{
		"up":   `{"kind":"bundle","dir":"up","length":3,"sha256":"` + SumHex(sha256.Sum256([]byte("abc"))) + `"}` + "\nabc",
		"down": `{"kind":"bundle","dir":"down","ref":"` + ref + `"}` + "\n",
	} {
		a, b := net.Pipe()
		go func() { _ = s.ServeFor(a, alice, old); a.Close() }()
		_ = b.SetDeadline(time.Now().Add(5 * time.Second))
		go b.Write([]byte(req))
		line, err := bufio.NewReader(b).ReadString('\n')
		b.Close()
		if err != nil || !strings.Contains(line, `"error":"cleared"`) {
			t.Errorf("%s on an old channel: %q, %v", name, line, err)
		}
	}
	if got := files(t, s); len(got) != 1 {
		t.Fatalf("files: %v; want only the offered one", got)
	}
	d, err := s.send(s.Gen(), ref, alice)
	if err != nil {
		t.Fatalf("a download on the new generation: %v", err)
	}
	d.Close()
}
