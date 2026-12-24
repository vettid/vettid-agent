//go:build linux

package runhelper

// The connector's side of the helper's protocol (AGENT-LINUX-RUNTIME §4,
// §7): the checks of the helper's socket before anything is sent, then
// frames and descriptors, with one reader that hands each message to its
// run.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
)

// ErrClosed is a connection to the helper that has ended.
var ErrClosed = errors.New("the run helper's connection has ended")

// connectWait bounds a whole connect (chosen; not in the spec).
const connectWait = 10 * time.Second

// dialRootSocket is the checked dial; a variable for tests.
var dialRootSocket = channel.DialRootSocket

// connectContext is ctx with the bound of a whole connect.
func connectContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, connectWait)
}

// Client is the connector's connection to its helper.
type Client struct {
	conn *Conn

	mu     sync.Mutex
	runs   map[string]chan Message
	slots  map[int]string // the slots' state as the helper told it at connect: "" clean
	nslots chan struct{}
	done   chan struct{}
	refuse string // the helper's word when it could not start, set before done closes
}

// Connect dials pairing n's helper socket with the checks of §4 (not a
// link, a socket of root's with the connector's group and mode 0660, the
// folders above it root's, a server running as uid 0), and waits for the
// helper's word on both slots.
func Connect(ctx context.Context, n string) (*Client, error) {
	gid, err := channel.ConnectorGID(n)
	if err != nil {
		return nil, err
	}
	return ConnectTo(ctx, SocketPath(n), gid)
}

// ConnectTo is Connect for a given socket path and group.
func ConnectTo(ctx context.Context, path string, gid uint32) (*Client, error) {
	// The whole connect (the retries of a full queue included) takes at
	// most connectWait, not that for the dial and again for the answer.
	ctx, cancel := connectContext(ctx)
	defer cancel()
	uc, err := dialRootSocket(ctx, path, gid)
	if err != nil {
		return nil, err
	}
	return newClient(ctx, uc)
}

// ErrNoAnswer is a connect whose time ran out before the helper said a
// word. It reads as before ("the run helper did not answer"), and it is a
// context.DeadlineExceeded (errors.Is), so a caller can tell its time ran
// out from a helper that cannot be reached.
var ErrNoAnswer error = noAnswer{}

type noAnswer struct{}

func (noAnswer) Error() string        { return "the run helper did not answer" }
func (noAnswer) Is(target error) bool { return target == context.DeadlineExceeded }

// newClient starts the reader on a connection and waits for the helper's
// word on both slots; it lets the connection go when it gives up.
func newClient(ctx context.Context, uc *net.UnixConn) (*Client, error) {
	c := &Client{conn: NewConn(uc), runs: map[string]chan Message{}, slots: map[int]string{}, nslots: make(chan struct{}), done: make(chan struct{})}
	go c.reader()
	select {
	case <-c.nslots:
	case <-c.done:
		c.Close() // the reader has ended; the socket is let go
		c.mu.Lock()
		w := c.refuse
		c.mu.Unlock()
		if w != "" {
			return nil, &StartError{Code: w, Msg: "the run helper did not start"}
		}
		return nil, ErrClosed
	case <-ctx.Done():
		c.Close()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrNoAnswer
		}
		return nil, ctx.Err()
	}
	return c, nil
}

// Close ends the connection: the helper then kills every run of it.
func (c *Client) Close() error { return c.conn.Close() }

// Alive says whether the connection is still open.
func (c *Client) Alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// SlotState says why a slot is out of use as the helper said when the
// connection opened: "" for a clean one, otherwise the reasons, fixed
// words separated by commas.
func (c *Client) SlotState(slot int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.slots[slot]
}

// reader hands each message to the run it names. Descriptors never come
// from the helper in this part; one that does ends the connection.
func (c *Client) reader() {
	defer func() {
		// The reader ending is the connection's end: the socket is let go.
		c.conn.Close()
		close(c.done)
		c.mu.Lock()
		for _, ch := range c.runs {
			close(ch)
		}
		c.runs = map[string]chan Message{}
		c.mu.Unlock()
	}()
	seen := 0
	for {
		m, files, err := c.conn.Read()
		if err != nil {
			return
		}
		if len(files) > 0 {
			closeAll(files)
			return
		}
		if m.Type == TypeError && m.Run == "" && seen == 0 {
			// The helper could not start and says so (NotReady).
			c.mu.Lock()
			c.refuse = m.ErrorCode()
			c.mu.Unlock()
			return
		}
		if m.Type == TypeSlot {
			c.mu.Lock()
			if m.Slot == 1 || m.Slot == 2 {
				c.slots[m.Slot] = m.Reason
				seen++
				if seen == 2 {
					close(c.nslots)
				}
			}
			c.mu.Unlock()
			continue
		}
		c.mu.Lock()
		ch := c.runs[m.Run]
		c.mu.Unlock()
		if ch == nil {
			continue
		}
		select {
		case ch <- m:
		default: // a run's reader that does not keep up loses the connection
			return
		}
		if m.Type == TypeEnded {
			// The run's last message: its entry is let go (what was sent
			// stays readable) and a later message for it is dropped.
			c.mu.Lock()
			if c.runs[m.Run] == ch {
				delete(c.runs, m.Run)
			}
			close(ch)
			c.mu.Unlock()
		}
	}
}

// NewRunID is a fresh run id: 32 hexadecimal digits from the system's
// random source.
func NewRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Run is one run's end of the conversation.
type Run struct {
	ID string
	c  *Client
	ch chan Message
}

func (c *Client) register(id string) (*Run, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return nil, ErrClosed
	default:
	}
	if _, dup := c.runs[id]; dup {
		return nil, errors.New("the run id is in use")
	}
	ch := make(chan Message, 32)
	c.runs[id] = ch
	return &Run{ID: id, c: c, ch: ch}, nil
}

// Request is a `start`: the fields, then the descriptors (the files are
// the caller's; Start closes none).
type Request struct {
	// Run is the run's id (NewRunID); the caller needs it before the start
	// to build the paths the helper makes; empty makes a new one.
	Run        string
	Slot       int
	Argv, Env  []string
	Cwd        *string
	SecretFile bool
	// Program is the sealed memory file; Streams are stdin, stdout and
	// stderr; Secret is the sealed memory file of a `file` secret.
	Program *os.File
	Streams [3]*os.File
	Secret  *os.File
}

// Start sends a `start` for a new run and returns it.
func (c *Client) Start(r Request) (*Run, error) {
	id := r.Run
	if id == "" {
		var err error
		if id, err = NewRunID(); err != nil {
			return nil, err
		}
	}
	run, err := c.register(id)
	if err != nil {
		return nil, err
	}
	files := []*os.File{r.Program, r.Streams[0], r.Streams[1], r.Streams[2]}
	if r.SecretFile {
		files = append(files, r.Secret)
	}
	m := Message{Type: TypeStart, V: ProtocolVersion, Slot: r.Slot, Run: id, Argv: r.Argv, Env: r.Env, Cwd: r.Cwd, SecretFile: r.SecretFile}
	if err := c.conn.Send(m, files...); err != nil {
		c.forget(run)
		return nil, err
	}
	return run, nil
}

// Check asks the helper for the administrator check alone (§7).
func (c *Client) Check() (*Run, error) {
	id, err := NewRunID()
	if err != nil {
		return nil, err
	}
	run, err := c.register(id)
	if err != nil {
		return nil, err
	}
	if err := c.conn.Send(Message{Type: TypeCheck, Run: id}); err != nil {
		c.forget(run)
		return nil, err
	}
	return run, nil
}

// forget lets go of this run's own registration: a later registration of
// the same id is not touched.
func (c *Client) forget(r *Run) {
	c.mu.Lock()
	if c.runs[r.ID] == r.ch {
		delete(c.runs, r.ID)
	}
	c.mu.Unlock()
}

// Next is the run's next message from the helper.
func (r *Run) Next(ctx context.Context) (Message, error) {
	select {
	case m, ok := <-r.ch:
		if !ok {
			return Message{}, ErrClosed
		}
		return m, nil
	case <-ctx.Done():
		return Message{}, ctx.Err()
	}
}

// Go approves the folder the helper named.
func (r *Run) Go(final string) error {
	return r.c.conn.Send(Message{Type: TypeGo, Run: r.ID, Final: final})
}

// Refuse ends the run before it starts.
func (r *Run) Refuse() error { return r.c.conn.Send(Message{Type: TypeRefuse, Run: r.ID}) }

// Terminate asks the helper to end the run (the connector's time limit).
func (r *Run) Terminate() error { return r.c.conn.Send(Message{Type: TypeTerminate, Run: r.ID}) }

// Collected tells the helper the outputs were read.
func (r *Run) Collected() error { return r.c.conn.Send(Message{Type: TypeCollected, Run: r.ID}) }

// Done forgets the run (after its `ended`).
func (r *Run) Done() { r.c.forget(r) }

// String names the run for a log: never anything of its request.
func (r *Run) String() string { return fmt.Sprintf("run %s", r.ID[:8]) }
