// Package filexfer keeps the files the stub and the service pass to each
// other over the channel's file operation (AGENT-PLAN §4.9 "Git
// transfers", "The bundle's way"): for now a git transfer's bundle, in
// either direction. The stub is no trust boundary: any program of the
// member can speak to the channel, so everything is checked here.
//
// A file comes with its exact length and SHA-256; bytes that are short,
// long or different are thrown away and no reference is given. Each file
// gets a random reference, which works once, for the Windows user that
// made it. Until a request takes an upload, or the stub takes a download,
// the file lives at most TTL; a taken upload lives as long as the request
// that took it. The store's folder is the service's own, which no runner
// can read, and it is emptied when the store opens.
package filexfer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The kinds of file (the header's kind). Only KindBundle is built; the
// files handed in and out of a run (A3.10d) can add theirs.
const KindBundle = "bundle"

// The limits (chosen; not in the spec, the lead's figures).
const (
	// MaxBundle is a bundle's largest size, as §4.9 bounds it.
	MaxBundle = 256 << 20
	// MaxPending is how many files not yet taken each direction may hold.
	MaxPending = 2
	// TTL is how long a file not yet taken is kept.
	TTL = 10 * time.Minute
)

// Stall ends an upload that sent nothing for this long; a variable for
// the tests.
var Stall = 60 * time.Second

// The refusals, as codes the channel's answer carries.
var (
	ErrTooLarge    = errors.New("file_too_large")
	ErrTooMany     = errors.New("too_many_files")
	ErrNoRoom      = errors.New("no_room")
	ErrMismatch    = errors.New("file_mismatch")
	ErrUnknownRef  = errors.New("unknown_ref")
	ErrStalled     = errors.New("upload_stalled")
	ErrUnknownKind = errors.New("unknown_kind")
)

// Direction is which way a file goes.
type Direction int

const (
	// Up is from the stub to the service (a push's bundle).
	Up Direction = iota
	// Down is from the service to the stub (a fetch's bundle).
	Down
)

type entry struct {
	dir     Direction
	user    string
	path    string
	size    int64
	sum     [32]byte
	created time.Time
	taken   bool
	// reading: a download has begun and its reader is open; the file is
	// removed only once it closes (release).
	reading bool
}

// removeLocked removes ref's entry and, unless a reader holds it, its
// file; a file being read goes when its reader closes. No new download
// starts either way: the entry is gone. The caller holds mu.
func (s *Store) removeLocked(ref string, e *entry) {
	if s.files[ref] == e {
		delete(s.files, ref)
	}
	if e.path != "" && !e.reading {
		_ = os.Remove(e.path)
	}
}

// Store is the files of one pairing's service.
type Store struct {
	dir string
	// Now, Free and the limits are replaced by tests.
	now     func() time.Time
	free    func(dir string) (uint64, error)
	maxSize int64
	mu      sync.Mutex
	files   map[string]*entry
}

// Open makes a store in dir, the service's own folder (made if absent),
// and removes everything in it: a file a stopped service left is never
// handed out. It is opened once per start of the service and outlives
// its pairings: a lost pairing is Clear, never a new Open, so a forget
// or a reader's close that comes late touches only its own old file.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return nil, fmt.Errorf("emptying %s: %w", dir, err)
		}
	}
	return &Store{dir: dir, now: time.Now, free: freeSpace, maxSize: MaxBundle, files: map[string]*entry{}}, nil
}

func newRef() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// sweep removes the files not taken within TTL. The caller holds mu.
func (s *Store) sweep() {
	now := s.now()
	for ref, e := range s.files {
		if !e.taken && now.Sub(e.created) > TTL {
			_ = os.Remove(e.path)
			delete(s.files, ref)
		}
	}
}

// pending counts the files of dir not yet taken. The caller holds mu.
func (s *Store) pending(dir Direction) int {
	n := 0
	for _, e := range s.files {
		if e.dir == dir && !e.taken {
			n++
		}
	}
	return n
}

// reserve checks the limits for a new file of size and makes its entry,
// not yet usable (its path empty).
func (s *Store) reserve(dir Direction, user string, size int64) (string, *entry, error) {
	if size < 0 || size > s.maxSize {
		return "", nil, ErrTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep()
	if s.pending(dir) >= MaxPending {
		return "", nil, ErrTooMany
	}
	if free, err := s.free(s.dir); err != nil || free < uint64(size) {
		return "", nil, ErrNoRoom
	}
	ref, err := newRef()
	if err != nil {
		return "", nil, err
	}
	e := &entry{dir: dir, user: user, size: size, created: s.now()}
	s.files[ref] = e
	return ref, e, nil
}

func (s *Store) drop(ref string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.files[ref]; e != nil {
		s.removeLocked(ref, e)
	}
}

// release ends e's download: its reader has closed, so its file is
// removed, and its entry if still there.
func (s *Store) release(ref string, e *entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.reading = false
	s.removeLocked(ref, e)
}

// deadliner is a connection whose reads can be bounded.
type deadliner interface {
	SetReadDeadline(time.Time) error
}

// Receive takes an upload of exactly size bytes whose SHA-256 is sum,
// from user, read from r; each read must bring bytes within Stall (when
// r can set a deadline). It answers the file's reference; on any
// failure the bytes are thrown away and no reference is given.
func (s *Store) Receive(user string, size int64, sum [32]byte, r io.Reader) (string, error) {
	ref, e, err := s.reserve(Up, user, size)
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.dir, ref+".up")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		s.drop(ref)
		return "", err
	}
	h := sha256.New()
	d, _ := r.(deadliner)
	buf := make([]byte, 64<<10)
	var n int64
	var rerr error
	for n < size {
		if d != nil {
			_ = d.SetReadDeadline(s.now().Add(Stall))
		}
		k, err := r.Read(buf[:min(int64(len(buf)), size-n)])
		if k > 0 {
			if _, werr := f.Write(buf[:k]); werr != nil {
				rerr = werr
				break
			}
			h.Write(buf[:k])
			n += int64(k)
		}
		if err != nil {
			rerr = err
			break
		}
	}
	if d != nil {
		_ = d.SetReadDeadline(time.Time{})
	}
	cerr := f.Close()
	var got [32]byte
	copy(got[:], h.Sum(nil))
	switch {
	case rerr != nil && n < size:
		_ = os.Remove(path)
		s.drop(ref)
		if errors.Is(rerr, os.ErrDeadlineExceeded) {
			return "", ErrStalled
		}
		return "", ErrMismatch
	case cerr != nil:
		_ = os.Remove(path)
		s.drop(ref)
		return "", cerr
	case got != sum:
		_ = os.Remove(path)
		s.drop(ref)
		return "", ErrMismatch
	}
	s.mu.Lock()
	e.path, e.sum = path, sum
	s.mu.Unlock()
	return ref, nil
}

// Taken is an upload a request took: it lives until Release.
type Taken struct {
	s    *Store
	ref  string
	Path string
	Size int64
	// Sum is the SHA-256 the upload was received with.
	Sum [32]byte
}

// Release deletes the taken file (the request ended, was refused, denied
// or stopped, or the pairing was lost) unless it was moved away.
func (t *Taken) Release() { t.s.drop(t.ref) }

// Take hands an upload to a request, once, for the user that made it.
// From then on it lives until Release, however long the member takes.
func (s *Store) Take(ref, user string) (*Taken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep()
	e := s.files[ref]
	if e == nil || e.dir != Up || e.user != user || e.taken || e.path == "" {
		return nil, ErrUnknownRef
	}
	e.taken = true
	return &Taken{s: s, ref: ref, Path: e.path, Size: e.size, Sum: e.sum}, nil
}

// OfferFile copies a file the service read on a handle it checked (a
// fetch's bundle in the run's work\out: runfolders.Run.OpenOutput) into
// a new file of the store's own, for user to download, and answers its
// reference. Exactly size bytes are copied, and nothing may follow them;
// otherwise nothing is kept (ErrMismatch). The caller closes f and
// removes the source.
func (s *Store) OfferFile(user string, f io.Reader, size int64) (string, error) {
	ref, e, err := s.reserve(Down, user, size)
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.dir, ref+".down")
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		s.drop(ref)
		return "", err
	}
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(out, h), io.LimitReader(f, size))
	var one [1]byte
	extra, _ := io.ReadFull(f, one[:])
	if werr := out.Close(); cerr == nil {
		cerr = werr
	}
	if cerr != nil || n != size || extra != 0 {
		_ = os.Remove(path)
		s.drop(ref)
		if cerr != nil {
			return "", cerr
		}
		return "", ErrMismatch
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	s.mu.Lock()
	e.path, e.sum = path, sum
	s.mu.Unlock()
	return ref, nil
}

func hashFile(path string) ([32]byte, int64, error) {
	var sum [32]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	copy(sum[:], h.Sum(nil))
	return sum, n, err
}

// Download is a file handed to the stub: its size and SHA-256, for the
// header, and its bytes.
type Download struct {
	Size int64
	Sum  [32]byte
	io.ReadCloser
}

// Send hands a download over, once, for the user it was offered to; the
// file is deleted when the returned reader is closed.
func (s *Store) Send(ref, user string) (*Download, error) {
	s.mu.Lock()
	s.sweep()
	e := s.files[ref]
	if e == nil || e.dir != Down || e.user != user || e.taken || e.path == "" {
		s.mu.Unlock()
		return nil, ErrUnknownRef
	}
	e.taken, e.reading = true, true
	s.mu.Unlock()
	f, err := os.Open(e.path)
	if err != nil {
		s.release(ref, e)
		return nil, err
	}
	return &Download{Size: e.size, Sum: e.sum, ReadCloser: &dropOnClose{f: f, drop: func() { s.release(ref, e) }}}, nil
}

type dropOnClose struct {
	f    *os.File
	drop func()
	once sync.Once
}

func (d *dropOnClose) Read(p []byte) (int, error) { return d.f.Read(p) }
func (d *dropOnClose) Close() error {
	err := d.f.Close()
	d.once.Do(d.drop)
	return err
}

// Forget deletes ref's file whatever its state (a refused request, a
// denial, a stop, a lost pairing, a kept answer that expired). A
// download that has begun keeps it until its reader closes; no new one
// starts.
func (s *Store) Forget(ref string) { s.drop(ref) }

// Clear deletes every file (the pairing is lost, or the service stops);
// one being downloaded goes when its reader closes.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ref, e := range s.files {
		s.removeLocked(ref, e)
	}
}

// SumHex and ParseSum are the header's form of a SHA-256.
func SumHex(sum [32]byte) string { return hex.EncodeToString(sum[:]) }

func ParseSum(s string) ([32]byte, bool) {
	var sum [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 || !bytes.Equal([]byte(hex.EncodeToString(b)), []byte(s)) {
		return sum, false
	}
	copy(sum[:], b)
	return sum, true
}
