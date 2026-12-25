package filexfer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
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
// untaken one is gone after the TTL.
func TestReferenceOnceForItsUser(t *testing.T) {
	s, c := newStore(t)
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
	c.t = c.t.Add(TTL + time.Hour)
	ref2 := up() // sweeps
	if _, err := os.Stat(tk.Path); err != nil {
		t.Fatalf("a taken file was swept: %v", err)
	}
	tk.Release()
	if _, err := os.Stat(tk.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("released, still there: %v", err)
	}
	c.t = c.t.Add(TTL + time.Second)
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
	if _, err := s.OfferFile(alice, bytes.NewReader(body), 3); err != nil {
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
		if _, err := s.OfferFile(alice, tc.r, tc.size); err == nil {
			t.Errorf("%s: kept", name)
		}
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
	}
	ref, err := s.OfferFile(alice, bytes.NewReader(body), int64(len(body)))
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

// TestDownloadOnce: an offered file goes once to its user with its size
// and SHA-256, and is deleted once read.
func TestDownloadOnce(t *testing.T) {
	s, _ := newStore(t)
	body := []byte("fetched bundle")
	ref, err := s.OfferFile(alice, bytes.NewReader(body), int64(len(body)))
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
	if _, err := s.Send(ref, alice); !errors.Is(err, ErrUnknownRef) {
		t.Fatalf("a second download: %v", err)
	}
	if got := files(t, s); len(got) != 0 {
		t.Fatalf("files kept: %v", got)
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
// through Forget (a kept answer's expiry, or the link's close) and Clear
// (a lost pairing): the reader reads it whole; no new download starts;
// the file goes when the reader closes.
func TestDownloadHeldAcrossForget(t *testing.T) {
	for _, how := range []string{"forget", "clear"} {
		s, _ := newStore(t)
		body := bytes.Repeat([]byte("bundle "), 20000)
		ref, err := s.OfferFile(alice, bytes.NewReader(body), int64(len(body)))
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
		if err != nil || !bytes.Equal(append(first, rest...), body) {
			t.Fatalf("%s: read %d bytes, %v", how, len(first)+len(rest), err)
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
	ref, err := s.OfferFile(alice, bytes.NewReader(old), int64(len(old)))
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Send(ref, alice)
	if err != nil {
		t.Fatal(err)
	}
	gone, err := s.OfferFile(alice, bytes.NewReader(old), int64(len(old)))
	if err != nil {
		t.Fatal(err)
	}
	s.Clear()
	body := []byte("the new pairing's bundle")
	newUp, err := s.Receive(bob, int64(len(body)), sha256.Sum256(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	newDown, err := s.OfferFile(bob, bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	s.Forget(ref)
	s.Forget(gone)
	if _, err := io.ReadAll(d); err != nil {
		t.Fatal(err)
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
