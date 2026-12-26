// Package filexfer keeps the files the stub and the service pass to each
// other over the channel's file operation (AGENT-PLAN §4.9 "Git
// transfers", "The bundle's way"): for now a git transfer's bundle, in
// either direction. The stub is no trust boundary: any program of the
// member can speak to the channel, so everything is checked here.
//
// A file comes with its exact length and SHA-256; bytes that are short,
// long or different are thrown away and no reference is given. Each file
// gets a random reference, for the Windows user that made it or that it
// is for. An upload works once: until a request takes it, it lives at
// most TTL from the end of its upload, and a taken one lives as long as
// the request that took it. A download (a fetched bundle) lives exactly
// as long as the answer that names it, and its user may read it more
// than once until then. Every file belongs to the store's generation:
// Clear, when the pairing goes, raises it, ends the uploads and
// downloads under way and deletes every file, and nothing of an earlier
// generation is ever handed out. The store's folder is the service's
// own, which no runner can read, and it is emptied when the store opens.
package filexfer

import (
	"bytes"
	"context"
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
	// MaxPending is how many uploads not yet taken the store may hold,
	// those under way included.
	MaxPending = 2
)

// Stall ends an upload that sent nothing for this long; TTL bounds an
// upload from its reservation: it must be whole by then, and one not yet
// taken is removed then. RetryEvery is how often a file whose delete
// failed is tried again while the store is idle. Variables for the
// tests.
var (
	Stall      = 60 * time.Second
	TTL        = 10 * time.Minute
	RetryEvery = 30 * time.Second
)

// The refusals, as codes the channel's answer carries.
var (
	ErrTooLarge   = errors.New("file_too_large")
	ErrTooMany    = errors.New("too_many_files")
	ErrNoRoom     = errors.New("no_room")
	ErrMismatch   = errors.New("file_mismatch")
	ErrUnknownRef = errors.New("unknown_ref")
	ErrStalled    = errors.New("upload_stalled")
	// ErrExpired: an upload not whole within TTL of its reservation.
	ErrExpired     = errors.New("upload_expired")
	ErrUnknownKind = errors.New("unknown_kind")
	// ErrCleared: the pairing went (Clear) while the file was under way.
	ErrCleared = errors.New("cleared")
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
	dir  Direction
	user string
	size int64
	gen  uint64
	// path and sum are set when the file is whole and published; until
	// then the entry is under way and its bytes are reserved.
	path string
	sum  [32]byte
	// taken: an upload a request took (once).
	taken bool
	// readers counts the open downloads of a fetched bundle; gone says the
	// entry was removed, so its file goes when the last reader closes.
	readers int
	gone    bool
	// deadline is an upload's: TTL from its reservation. timer removes
	// it then, if it is whole and not yet taken.
	deadline time.Time
	timer    *time.Timer
}

// op is a file operation under way: Clear ends it.
type op struct {
	mu    sync.Mutex
	ended bool
	// d bounds an upload's reads; f is a download's file.
	d deadliner
	f *os.File
}

// end ends o: an upload's next read fails at once, a download's file
// is closed.
func (o *op) end() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.ended = true
	if o.d != nil {
		_ = o.d.SetReadDeadline(time.Unix(1, 0))
	}
	if o.f != nil {
		_ = o.f.Close()
	}
}

// isEnded says Clear ended o.
func (o *op) isEnded() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ended
}

// MinFree is the free space an upload or a fetched bundle must leave on
// the store's volume, after the files under way: a full disk would stop
// the service's state and logs, and the run's own work folder (chosen;
// not in the spec).
const MinFree = 512 << 20

// Store is the files of one pairing's service.
type Store struct {
	dir string
	// Now, Free and the limits are replaced by tests.
	now     func() time.Time
	free    func(dir string) (uint64, error)
	maxSize int64
	// minFree is the free space a new file must leave on the store's
	// volume, after the files under way (MinFree).
	minFree uint64
	// remove deletes a file (os.Remove); replaced by tests.
	remove func(string) error
	// beforePublish, set by tests only, runs as publish begins.
	beforePublish func(ref string)
	mu            sync.Mutex
	files         map[string]*entry
	gen           uint64
	ops           map[*op]struct{}
	// retry holds the files whose delete failed: tried again at every
	// sweep, and by retryTimer while any is left.
	retry      []string
	retryTimer *time.Timer
}

// Open makes a store in dir, the service's own folder (made if absent),
// and removes everything in it: a file a stopped service left is never
// handed out. It is opened once per start of the service and outlives
// its pairings: a lost pairing is Clear, never a new Open.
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
	return &Store{dir: dir, now: time.Now, free: freeSpace, maxSize: MaxBundle, minFree: MinFree, remove: os.Remove,
		files: map[string]*entry{}, ops: map[*op]struct{}{}}, nil
}

func newRef() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// deleteLocked deletes path; a failed delete is kept to be tried again.
// The caller holds mu.
func (s *Store) deleteLocked(path string) {
	if err := s.remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.retry = append(s.retry, path)
		s.armRetryLocked()
	}
}

// armRetryLocked starts the retry timer while a failed delete is left
// and none is running: a file whose delete failed is tried again every
// RetryEvery, also when the store is idle. The caller holds mu.
func (s *Store) armRetryLocked() {
	if len(s.retry) == 0 || s.retryTimer != nil {
		return
	}
	s.retryTimer = time.AfterFunc(RetryEvery, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.retryTimer = nil
		s.sweep()
	})
}

// sweep tries the failed deletes again, and keeps the retry timer
// running while any is left. The caller holds mu.
func (s *Store) sweep() {
	left := s.retry[:0:0]
	for _, p := range s.retry {
		if err := s.remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			left = append(left, p)
		}
	}
	s.retry = left
	s.armRetryLocked()
}

// removeLocked removes ref's entry and, unless a reader holds it, its
// file; a file being read goes when its last reader closes. No new use
// starts either way: the entry is gone. The caller holds mu.
func (s *Store) removeLocked(ref string, e *entry) {
	if s.files[ref] == e {
		delete(s.files, ref)
	}
	e.gone = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	if e.path != "" && e.readers == 0 {
		s.deleteLocked(e.path)
	}
}

// pending counts the uploads not yet taken, those under way included.
// The caller holds mu.
func (s *Store) pending() int {
	n := 0
	for _, e := range s.files {
		if e.dir == Up && !e.taken {
			n++
		}
	}
	return n
}

// reserved is the bytes of the files under way. The caller holds mu.
func (s *Store) reserved() uint64 {
	var n uint64
	for _, e := range s.files {
		if e.path == "" {
			n += uint64(e.size)
		}
	}
	return n
}

// anyGen, as a channel's generation, is the store's current one: the
// service's own uses (OfferFile) and Receive and Send called directly.
const anyGen = ^uint64(0)

// Gen is the store's generation: Clear (the pairing goes) starts a new
// one. A file channel takes it at its admission (ServeFor).
func (s *Store) Gen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// ofGen says whether gen (a channel's) is the store's current one. The
// caller holds mu.
func (s *Store) ofGen(gen uint64) bool { return gen == anyGen || gen == s.gen }

// reserve checks the limits for a new file of size and makes its entry,
// under way (its path empty), with an op Clear can end; for a channel of
// another generation than the store's, ErrCleared.
func (s *Store) reserve(gen uint64, dir Direction, user string, size int64) (string, *entry, *op, error) {
	if size < 0 || size > s.maxSize {
		return "", nil, nil, ErrTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep()
	if !s.ofGen(gen) {
		return "", nil, nil, ErrCleared
	}
	if dir == Up && s.pending() >= MaxPending {
		return "", nil, nil, ErrTooMany
	}
	if free, err := s.free(s.dir); err != nil || free < s.reserved()+uint64(size)+s.minFree {
		return "", nil, nil, ErrNoRoom
	}
	ref, err := newRef()
	if err != nil {
		return "", nil, nil, err
	}
	e := &entry{dir: dir, user: user, size: size, gen: s.gen}
	if dir == Up {
		e.deadline = s.now().Add(TTL)
	}
	s.files[ref] = e
	o := &op{}
	s.ops[o] = struct{}{}
	return ref, e, o, nil
}

// publish makes e's whole file at path usable, under the lock and only
// if the entry is still there and of this generation; otherwise the file
// is deleted and the answer is ErrCleared. Likewise if ctx is done (the
// answer is then its error). An upload gets its timer, to its deadline.
func (s *Store) publish(ctx context.Context, ref string, e *entry, o *op, path string, sum [32]byte) error {
	if s.beforePublish != nil {
		s.beforePublish(ref)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ops, o)
	if s.files[ref] != e || e.gen != s.gen || o.isEnded() {
		s.deleteLocked(path)
		s.removeLocked(ref, e)
		return ErrCleared
	}
	if err := ctx.Err(); err != nil {
		s.deleteLocked(path)
		s.removeLocked(ref, e)
		return err
	}
	// An upload's deadline is decided here, under the lock, not by its
	// timer (which only tidies up): one whole only at or after it is
	// never published.
	if e.dir == Up && !s.now().Before(e.deadline) {
		s.deleteLocked(path)
		s.removeLocked(ref, e)
		return ErrExpired
	}
	e.path, e.sum = path, sum
	if e.dir == Up {
		e.timer = time.AfterFunc(max(e.deadline.Sub(s.now()), 0), func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.files[ref] == e && !e.taken {
				s.removeLocked(ref, e)
			}
			s.sweep()
		})
	}
	return nil
}

// fail ends an operation under way: its file is deleted and its entry
// removed.
func (s *Store) fail(ref string, e *entry, o *op, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ops, o)
	if path != "" {
		s.deleteLocked(path)
	}
	s.removeLocked(ref, e)
}

// deadliner is a connection whose reads can be bounded.
type deadliner interface {
	SetReadDeadline(time.Time) error
}

// Receive takes an upload of exactly size bytes whose SHA-256 is sum,
// from user, read from r; each read must bring bytes within Stall, and
// the whole upload must be in within TTL of its reservation (when r can
// set a deadline; otherwise both are checked between reads). It answers
// the file's reference; on any failure, Clear included, the bytes are
// thrown away and no reference is given.
func (s *Store) Receive(user string, size int64, sum [32]byte, r io.Reader) (string, error) {
	return s.receive(anyGen, user, size, sum, r)
}

// receive is Receive for a channel of generation gen.
func (s *Store) receive(gen uint64, user string, size int64, sum [32]byte, r io.Reader) (string, error) {
	ref, e, o, err := s.reserve(gen, Up, user, size)
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.dir, ref+".up")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		s.fail(ref, e, o, "")
		return "", err
	}
	h := sha256.New()
	d, _ := r.(deadliner)
	o.mu.Lock()
	o.d = d
	o.mu.Unlock()
	buf := make([]byte, 64<<10)
	var n int64
	var rerr error
	for n < size {
		// The deadline is set under o's lock, so a Clear's past deadline
		// is never replaced by a later one.
		o.mu.Lock()
		if o.ended {
			o.mu.Unlock()
			rerr = ErrCleared
			break
		}
		now := s.now()
		if !now.Before(e.deadline) {
			o.mu.Unlock()
			rerr = ErrExpired
			break
		}
		if d != nil {
			until := now.Add(Stall)
			if e.deadline.Before(until) {
				until = e.deadline
			}
			_ = d.SetReadDeadline(until)
		}
		o.mu.Unlock()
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
	o.mu.Lock()
	if d != nil && !o.ended {
		_ = d.SetReadDeadline(time.Time{})
	}
	ended := o.ended
	o.mu.Unlock()
	cerr := f.Close()
	var got [32]byte
	copy(got[:], h.Sum(nil))
	switch {
	case ended:
		s.fail(ref, e, o, path)
		return "", ErrCleared
	case errors.Is(rerr, ErrExpired) || rerr != nil && n < size && errors.Is(rerr, os.ErrDeadlineExceeded) && !s.now().Before(e.deadline):
		s.fail(ref, e, o, path)
		return "", ErrExpired
	case rerr != nil && n < size:
		s.fail(ref, e, o, path)
		if errors.Is(rerr, os.ErrDeadlineExceeded) {
			return "", ErrStalled
		}
		return "", ErrMismatch
	case cerr != nil:
		s.fail(ref, e, o, path)
		return "", cerr
	case got != sum:
		s.fail(ref, e, o, path)
		return "", ErrMismatch
	case !s.now().Before(e.deadline):
		s.fail(ref, e, o, path)
		return "", ErrExpired
	}
	if err := s.publish(context.Background(), ref, e, o, path, sum); err != nil {
		return "", err
	}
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

func (s *Store) drop(ref string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.files[ref]; e != nil {
		s.removeLocked(ref, e)
	}
}

// usable is ref's entry if it is whole, of this generation, of dir and
// for user. The caller holds mu. Its generation check, like publish's
// checks of the generation and of an ended operation, is a second
// guard: Clear removes every entry too, so an entry of an older
// generation is not found in the first place.
func (s *Store) usable(ref, user string, dir Direction) *entry {
	e := s.files[ref]
	if e == nil || e.dir != dir || e.user != user || e.path == "" || e.gen != s.gen {
		return nil
	}
	return e
}

// Take hands an upload to a request, once, for the user that made it.
// From then on it lives until Release, however long the member takes.
func (s *Store) Take(ref, user string) (*Taken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep()
	e := s.usable(ref, user, Up)
	if e == nil || e.taken {
		return nil, ErrUnknownRef
	}
	// Past its deadline an upload is gone, whether or not its timer has
	// removed it yet.
	if !s.now().Before(e.deadline) {
		s.removeLocked(ref, e)
		return nil, ErrUnknownRef
	}
	e.taken = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	return &Taken{s: s, ref: ref, Path: e.path, Size: e.size, Sum: e.sum}, nil
}

// Discard deletes an upload of user's not yet taken (a request refused
// before it took its bundle); any other reference is left alone.
func (s *Store) Discard(ref, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.usable(ref, user, Up); e != nil && !e.taken {
		s.removeLocked(ref, e)
	}
}

// OfferFile copies a file the service read on a handle it checked (a
// fetch's bundle in the run's work\out: runfolders.Run.OpenOutput) into
// a new file of the store's own, for user to download, and answers its
// reference. Exactly size bytes are copied, and nothing may follow them;
// otherwise nothing is kept (ErrMismatch); a read that fails, the last
// one too, keeps nothing either. It stops with ctx, checked up to the
// publication, and with Clear; a read already blocked is not
// interrupted. The file lives until Forget or Clear. The caller closes f.
func (s *Store) OfferFile(ctx context.Context, user string, f io.Reader, size int64) (string, error) {
	ref, e, o, err := s.reserve(anyGen, Down, user, size)
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.dir, ref+".down")
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		s.fail(ref, e, o, "")
		return "", err
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	var n int64
	var cerr error
	lr := io.LimitReader(f, size)
	for {
		if err := ctx.Err(); err != nil {
			cerr = err
			break
		}
		if o.isEnded() {
			cerr = ErrCleared
			break
		}
		k, err := lr.Read(buf)
		if k > 0 {
			if _, werr := out.Write(buf[:k]); werr != nil {
				cerr = werr
				break
			}
			h.Write(buf[:k])
			n += int64(k)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			cerr = err
			break
		}
	}
	extra := 0
	if cerr == nil {
		var one [1]byte
		var err error
		extra, err = io.ReadFull(f, one[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			cerr = err
		}
	}
	if werr := out.Close(); cerr == nil {
		cerr = werr
	}
	if cerr != nil || n != size || extra != 0 {
		s.fail(ref, e, o, path)
		if cerr != nil {
			return "", cerr
		}
		return "", ErrMismatch
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	if err := s.publish(ctx, ref, e, o, path, sum); err != nil {
		return "", err
	}
	return ref, nil
}

// Download is a file handed to the stub: its size and SHA-256, for the
// header, and its bytes.
type Download struct {
	Size int64
	Sum  [32]byte
	io.ReadCloser
}

// Send hands a fetched bundle over to the user it was offered to, as
// often as asked until it is forgotten; a forgotten or cleared file goes
// when its last reader closes, and Clear ends the readers under way.
func (s *Store) Send(ref, user string) (*Download, error) {
	return s.send(anyGen, ref, user)
}

// send is Send for a channel of generation gen: one of another
// generation than the store's gets ErrCleared.
func (s *Store) send(gen uint64, ref, user string) (*Download, error) {
	s.mu.Lock()
	s.sweep()
	if !s.ofGen(gen) {
		s.mu.Unlock()
		return nil, ErrCleared
	}
	e := s.usable(ref, user, Down)
	if e == nil {
		s.mu.Unlock()
		return nil, ErrUnknownRef
	}
	f, err := os.Open(e.path)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	e.readers++
	o := &op{f: f}
	s.ops[o] = struct{}{}
	s.mu.Unlock()
	return &Download{Size: e.size, Sum: e.sum, ReadCloser: &reader{s: s, e: e, o: o}}, nil
}

// reader is one download of a fetched bundle.
type reader struct {
	s    *Store
	e    *entry
	o    *op
	once sync.Once
}

func (r *reader) Read(p []byte) (int, error) {
	if r.o.isEnded() {
		return 0, ErrCleared
	}
	return r.o.f.Read(p)
}

func (r *reader) Close() error {
	err := r.o.f.Close()
	r.once.Do(func() {
		s := r.s
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.ops, r.o)
		r.e.readers--
		if r.e.gone && r.e.readers == 0 && r.e.path != "" {
			s.deleteLocked(r.e.path)
		}
	})
	if r.o.isEnded() {
		return nil
	}
	return err
}

// Forget deletes ref's file whatever its state (a refused request, a
// denial, a stop, a kept answer that expired). A download that has begun
// keeps it until its reader closes; no new one starts.
func (s *Store) Forget(ref string) { s.drop(ref) }

// Clear is the pairing's end: the generation is raised, the uploads and
// downloads under way are ended, and every file is deleted (one being
// read goes when its reader closes). Nothing of an earlier generation is
// handed out after it.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	for o := range s.ops {
		o.end()
	}
	for ref, e := range s.files {
		s.removeLocked(ref, e)
	}
	s.sweep()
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
