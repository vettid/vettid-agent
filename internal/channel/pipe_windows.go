//go:build windows

package channel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")
	procWaitNamedPipeW             = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")
)

const (
	// clientAccess is what every client asks for: read and write of data,
	// and READ_CONTROL for the owner check. Never GENERIC_WRITE, which
	// holds FILE_APPEND_DATA, the right to create an instance.
	clientAccess = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.READ_CONTROL
	// clientMask is what the member's and the Administrators' entries
	// grant: clientAccess and the two rights CreateFileW adds to every
	// open (SYNCHRONIZE, FILE_READ_ATTRIBUTES), 0x120083. Not
	// FILE_APPEND_DATA (FILE_CREATE_PIPE_INSTANCE), FILE_WRITE_ATTRIBUTES,
	// WRITE_DAC or WRITE_OWNER.
	clientMask = clientAccess | windows.SYNCHRONIZE | windows.FILE_READ_ATTRIBUTES

	// maxInstances: the pipe allows as many instances as Windows does,
	// so that making the next one never fails for want of room; the
	// clients served at once are bounded by maxConns instead.
	maxInstances = windows.PIPE_UNLIMITED_INSTANCES
	// maxConns bounds the clients connected at once; one beyond it is
	// told the channel is busy (chosen; not in the spec). adminReserve
	// more are kept for an elevated administrator who is not the member
	// (chosen; not in the spec): the member's own processes (the agent
	// among them) can fill maxConns, but can't hold the places an
	// administrator needs for pair, forget or status. They can still
	// contend for the one waiting instance: a member connecting in a loop
	// may win it before an administrator's Dial, which retries for its
	// Wait (5 s by default).
	maxConns     = 16
	adminReserve = 2
	bufSize      = 64 << 10

	// helloWait bounds each end's hello (chosen; not in the spec).
	helloWait = 10 * time.Second

	tokenIsAppContainer = 29 // TOKEN_INFORMATION_CLASS TokenIsAppContainer
	integrityHigh       = 0x3000
)

// ServiceAccount is the account that must own pairing n's channel, as
// the client checks it: the SID of the virtual service account
// NT SERVICE\vettid-agent-<n>.
func ServiceAccount(n string) string { return ServiceSID(ServiceName(n)) }

// PipePath is the full path of the pipe named pipe.
func PipePath(pipe string) string { return `\\.\pipe\` + pipe }

// pipeSDDL is the pipe's security descriptor: owned by the service,
// which alone may create instances; the member and the Administrators
// group may read and write data and read the owner; NETWORK is denied.
// An administrator whose token is not elevated holds Administrators as a
// deny-only group, so that entry admits only an elevated one. extra
// adds entries (tests only).
func pipeSDDL(owner, member, extra string) string {
	return fmt.Sprintf("O:%sD:P(D;;GA;;;NU)(A;;GA;;;%s)(A;;0x%x;;;%s)(A;;0x%x;;;BA)%s",
		owner, owner, clientMask, member, clientMask, extra)
}

// ListenConfig configures Listen.
type ListenConfig struct {
	// Pipe is the pipe's name, without \\.\pipe\.
	Pipe string
	// Owner is the service's SID (the account the server runs as), the
	// pipe's owner. Member is the member's SID.
	Owner, Member string
	// Version is this program's version; a client of another version is
	// refused.
	Version string
	// OnRefused, if set, is told of each client refused before Accept
	// returns it (its operation if it named one, and why). It must not
	// block.
	OnRefused func(op Op, err error)

	extraSDDL     string // tests only: more access entries
	noNetworkDeny bool   // tests only: leave out the NETWORK deny, to test PIPE_REJECT_REMOTE_CLIENTS alone
}

// Listener is the server end: the service's. One goroutine of its own
// (started by the first Accept) waits for clients, one at a time, and
// identifies each from its token before reading anything from it: a
// client that is neither the member nor an elevated administrator is
// refused at once, without its hello being read. Each admitted
// client's hello is then read in a goroutine of its own, so a client
// that connects and says nothing holds only its own place (one of
// maxConns, for at most helloWait), never the clients behind it.
type Listener struct {
	cfg    ListenConfig
	path   *uint16
	sa     *windows.SecurityAttributes
	member *windows.SID
	admins *windows.SID

	ctx    context.Context
	cancel context.CancelFunc

	start sync.Once
	done  chan struct{} // closed when the accepting goroutine has ended
	hello sync.WaitGroup

	// ready holds clients whose hello was read and admitted, for Accept.
	// Only a client counted in live is sent, and only under mu while the
	// listener is open, so it never holds more than maxConns+adminReserve
	// (the most clients live allows) and a send never blocks.
	ready chan *ServerConn

	mu sync.Mutex
	// next is the instance waiting for a client. Once the accepting
	// goroutine has started, it alone closes it; before that, Close does.
	// There is always one while the listener is open, so the pipe's name
	// is never free.
	next    windows.Handle
	started bool
	closed  bool
	broken  error
	live    int // clients connected and not yet closed (maxConns)

	afterReplace func() // tests only: runs once a failed instance is closed
}

// errClosed: the listener was closed.
var errClosed = errors.New("the channel is closed")

// Listen creates the pipe with FILE_FLAG_FIRST_PIPE_INSTANCE: if its
// name is taken (another account made it first), it returns
// ErrNameTaken and the service must not start.
func Listen(cfg ListenConfig) (*Listener, error) {
	member, err := windows.StringToSid(cfg.Member)
	if err != nil {
		return nil, fmt.Errorf("the member's SID: %w", err)
	}
	if _, err := windows.StringToSid(cfg.Owner); err != nil {
		return nil, fmt.Errorf("the service's SID: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	sddl := pipeSDDL(cfg.Owner, cfg.Member, cfg.extraSDDL)
	if cfg.noNetworkDeny {
		sddl = strings.Replace(sddl, "(D;;GA;;;NU)", "", 1)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("the pipe's access: %w", err)
	}
	path, err := windows.UTF16PtrFromString(PipePath(cfg.Pipe))
	if err != nil {
		return nil, err
	}
	l := &Listener{cfg: cfg, path: path, member: member, admins: admins,
		sa:    &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd},
		done:  make(chan struct{}),
		ready: make(chan *ServerConn, maxConns+adminReserve)}
	h, err := l.instance(true)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("%w (%v)", ErrNameTaken, err)
		}
		return nil, err
	}
	l.next = h
	l.ctx, l.cancel = context.WithCancel(context.Background())
	return l, nil
}

func (l *Listener) instance(first bool) (windows.Handle, error) {
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	mode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS)
	return windows.CreateNamedPipe(l.path, flags, mode, maxInstances, bufSize, bufSize, 0, l.sa)
}

// Close stops accepting, closes the waiting instance and every admitted
// client Accept has not yet returned, and waits for the listener's
// goroutines to end. Connections Accept returned stay open.
func (l *Listener) Close() error {
	l.cancel()
	l.mu.Lock()
	l.closed = true
	started := l.started
	var err error
	if !started && l.next != 0 {
		err = windows.CloseHandle(l.next)
		l.next = 0
	}
	l.mu.Unlock()
	if started {
		<-l.done
	}
	l.hello.Wait()
	for {
		select {
		case c := <-l.ready:
			c.Close()
		default:
			return err
		}
	}
}

// ServerConn is an admitted client, waiting for the service's answer:
// Accept (the operation's bytes follow) or Refuse. Close it with
// ServerConn.Close (or Refuse), never through the embedded File: only
// ServerConn.Close gives its place back to the maxConns count, and a
// connection closed otherwise keeps it for good.
type ServerConn struct {
	*os.File
	Op       Op
	Identity Identity
	version  string
	l        *Listener
	once     sync.Once
}

// Accept answers the client's hello: the operation may start.
func (c *ServerConn) Accept() error { return accept(c.File, c.version) }

// Refuse answers the client's hello with a refusal (ErrInUse, for a
// second stub on the pairing) and closes the connection.
func (c *ServerConn) Refuse(err error) error {
	rerr := refuse(c.File, c.version, err)
	cerr := c.Close()
	return errors.Join(rerr, cerr)
}

// Close closes the connection, which then no longer counts toward
// maxConns.
func (c *ServerConn) Close() error {
	err := c.File.Close()
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.live--
		c.l.mu.Unlock()
	})
	return err
}

// Accept waits for a client that named an operation it may run, from a
// token the pipe could identify (Admit). Clients refused on the way are
// told so and reported to OnRefused, which may then be called from
// several goroutines at once. Accept returns only an admitted client, or
// an error once ctx ends, the listener is closed, or the pipe can't go
// on (then the service should stop). Clients keep being accepted while
// no Accept waits, up to maxConns.
func (l *Listener) Accept(ctx context.Context) (*ServerConn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, errClosed
	}
	if !l.started {
		l.started = true
		go l.serve()
	}
	l.mu.Unlock()
	select {
	case c := <-l.ready:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.done:
	}
	// The accepting goroutine has ended; a client admitted before that
	// may still be waiting.
	select {
	case c := <-l.ready:
		return c, nil
	default:
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, errClosed
	}
	return nil, l.broken
}

// clientError is one client's failure; Accept goes on to the next.
type clientError struct {
	op  Op
	err error
}

func (e *clientError) Error() string { return e.err.Error() }

// refused tells OnRefused of one client refused.
func (l *Listener) refused(op Op, err error) {
	if l.cfg.OnRefused != nil {
		l.cfg.OnRefused(op, err)
	}
}

// serve is the accepting goroutine: it waits for one client at a time,
// until the listener is closed or the pipe can't go on (l.broken).
func (l *Listener) serve() {
	defer close(l.done)
	for {
		c, err := l.acceptOne()
		var ce *clientError
		switch {
		case err == nil:
			l.hello.Add(1)
			go l.readHello(c)
		case errors.As(err, &ce):
			l.refused(ce.op, ce.err)
		default:
			return
		}
	}
}

// acceptOne waits for the next client on the waiting instance, makes the
// next instance, and identifies the client from its token. It returns a
// client that is the member or an elevated administrator, whose hello is
// still to be read; a *clientError for a client refused; or another
// error when the listener is closed or broken.
func (l *Listener) acceptOne() (*ServerConn, error) {
	l.mu.Lock()
	h := l.next
	l.mu.Unlock()
	cerr := connect(l.ctx, h)

	l.mu.Lock()
	if l.closed || l.ctx.Err() != nil {
		l.next = 0
		l.mu.Unlock()
		windows.CloseHandle(h)
		return nil, errClosed
	}
	// h is connected, or failed (a client that came and left before the
	// connection, ERROR_NO_DATA): either way it is replaced. The next
	// instance is made before h is handed out or closed, so the pipe's
	// name is never free while the service runs.
	nh, ierr := l.instance(false)
	if ierr != nil {
		// h still holds the name; the service must stop.
		l.broken = fmt.Errorf("the channel can't make a new instance: %w", ierr)
		l.next = 0
		broken := l.broken
		l.mu.Unlock()
		// A client connected on h is not served either.
		windows.CloseHandle(h)
		return nil, broken
	}
	l.next = nh
	if cerr != nil {
		l.mu.Unlock()
		windows.CloseHandle(h)
		if l.afterReplace != nil {
			l.afterReplace()
		}
		return nil, &clientError{err: cerr}
	}
	l.live++
	live := l.live
	l.mu.Unlock()

	c := &ServerConn{File: os.NewFile(uintptr(h), PipePath(l.cfg.Pipe)), version: l.cfg.Version, l: l}
	// Refusals before the hello is read are written at once: the client
	// reads them after its own hello (Dial reads the answer even if its
	// hello could not be written).
	busy := func() (*ServerConn, error) {
		_ = refuse(c.File, l.cfg.Version, ErrBusy)
		c.Close()
		return nil, &clientError{err: ErrBusy}
	}
	if live > maxConns+adminReserve {
		return busy()
	}
	id, err := identify(h, l.member, l.admins)
	if err == nil && !id.Member && !id.ElevatedAdmin {
		err = errNeitherMemberNorAdmin
	}
	if err != nil {
		_ = refuse(c.File, l.cfg.Version, ErrNotAllowed)
		c.Close()
		return nil, &clientError{err: err}
	}
	if live > maxConns && !(id.ElevatedAdmin && !id.Member) {
		return busy()
	}
	c.Identity = id
	return c, nil
}

// errNeitherMemberNorAdmin: the client's token is neither the member's
// nor an elevated administrator's. Only an access entry added beyond
// pipeSDDL's lets such a client open the pipe at all.
var errNeitherMemberNorAdmin = errors.New("the client is neither the member nor an elevated administrator")

// readHello reads an identified client's hello, within helloWait, and
// hands the client to Accept if Admit lets it run its operation.
func (l *Listener) readHello(c *ServerConn) {
	defer l.hello.Done()
	_ = c.SetDeadline(time.Now().Add(helloWait))
	stop := context.AfterFunc(l.ctx, func() { _ = c.SetDeadline(time.Now()) })
	op, err := readClientHello(c.File, l.cfg.Version)
	if err == nil {
		err = Admit(op, c.Identity)
		if err != nil {
			// The client learns only not_allowed, or member_is_admin.
			why := ErrNotAllowed
			if errors.Is(err, ErrMemberIsAdmin) {
				why = ErrMemberIsAdmin
			}
			_ = refuse(c.File, l.cfg.Version, why)
		}
	}
	if !stop() && err == nil {
		err = errClosed
	}
	if err != nil {
		c.Close()
		if !errors.Is(err, errClosed) {
			l.refused(op, err)
		}
		return
	}
	_ = c.SetDeadline(time.Time{})
	c.Op = op
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		c.Close()
		return
	}
	l.ready <- c
	l.mu.Unlock()
}

// connect waits for a client on instance h until ctx ends.
func connect(ctx context.Context, h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	err = windows.ConnectNamedPipe(h, ov)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return err
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			_ = windows.CancelIoEx(h, ov)
		case <-done:
		}
	}()
	var n uint32
	err = windows.GetOverlappedResult(h, ov, &n, true)
	close(done)
	wg.Wait()
	return err
}

// identify reads the client of h from its token, at the level the
// client allowed (identification): never from its process id. A client
// that allowed only anonymous, and an AppContainer client, are refused.
// It runs on a thread of its own, which ends if the thread can't stop
// impersonating.
func identify(h windows.Handle, member, admins *windows.SID) (Identity, error) {
	type result struct {
		id  Identity
		err error
	}
	ch := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		r, _, e := procImpersonateNamedPipeClient.Call(uintptr(h))
		if r == 0 {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("the client can't be identified: %w", e)}
			return
		}
		var tok windows.Token
		oerr := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
		if err := windows.RevertToSelf(); err != nil {
			// The thread stays locked and ends with this goroutine.
			if oerr == nil {
				tok.Close()
			}
			ch <- result{err: fmt.Errorf("the client can't be identified: %w", err)}
			return
		}
		runtime.UnlockOSThread()
		if oerr != nil {
			ch <- result{err: fmt.Errorf("the client can't be identified: %w", oerr)}
			return
		}
		defer tok.Close()
		id, err := tokenIdentity(tok, member, admins)
		ch <- result{id, err}
	}()
	r := <-ch
	return r.id, r.err
}

// tokenIdentity reads an impersonation token of a client.
func tokenIdentity(tok windows.Token, member, admins *windows.SID) (Identity, error) {
	level, err := tokenUint32(tok, windows.TokenImpersonationLevel)
	if err != nil {
		return Identity{}, fmt.Errorf("the client's token: %w", err)
	}
	if level < windows.SecurityIdentification {
		return Identity{}, errors.New("the client is anonymous")
	}
	ac, err := tokenUint32(tok, tokenIsAppContainer)
	if err != nil {
		return Identity{}, fmt.Errorf("the client's token: %w", err)
	}
	if ac != 0 {
		return Identity{}, errors.New("the client runs in an AppContainer")
	}
	user, err := tok.GetTokenUser()
	if err != nil {
		return Identity{}, fmt.Errorf("the client's token: %w", err)
	}
	if user.User.Sid.IsWellKnown(windows.WinAnonymousSid) {
		return Identity{}, errors.New("the client is anonymous")
	}
	id := Identity{Member: windows.EqualSid(user.User.Sid, member), User: user.User.Sid.String()}
	holds, err := holdsGroup(tok, admins)
	if err != nil {
		return Identity{}, fmt.Errorf("the client's token: %w", err)
	}
	id.HoldsAdmins = holds
	admin, err := tok.IsMember(admins)
	if err != nil {
		return Identity{}, fmt.Errorf("the client's token: %w", err)
	}
	if admin {
		il, err := integrity(tok)
		if err != nil {
			return Identity{}, fmt.Errorf("the client's token: %w", err)
		}
		id.ElevatedAdmin = il >= integrityHigh
	}
	id.MemberBuiltinAdmin = builtinAdministrator(member)
	id.UACOff = !uacInForce()
	return id, nil
}

// uacKeyPath holds EnableLUA, the setting that turns User Account Control
// on (1) or off (0) at the next restart.
const uacKeyPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

// elevationUACEnabled is RtlQueryElevationFlags' ELEVATION_UAC_ENABLED:
// User Account Control is running now.
const elevationUACEnabled = 0x1

var procRtlQueryElevationFlags = windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlQueryElevationFlags")

// Test seams, the real reads outside tests.
var (
	// readEnableLUA reads EnableLUA and its registry type.
	readEnableLUA = func() (uint64, uint32, error) {
		return readIntegerValue(registry.LOCAL_MACHINE, uacKeyPath, "EnableLUA")
	}
	// elevationFlags reads RtlQueryElevationFlags: how User Account
	// Control runs now, whatever the registry says until the next restart.
	elevationFlags = func() (uint32, error) {
		if err := procRtlQueryElevationFlags.Find(); err != nil {
			return 0, err
		}
		var f uint32
		if st, _, _ := procRtlQueryElevationFlags.Call(uintptr(unsafe.Pointer(&f))); uint32(st) != 0 {
			return 0, fmt.Errorf("RtlQueryElevationFlags: NTSTATUS %#x", uint32(st))
		}
		return f, nil
	}
)

// readIntegerValue reads an integer registry value and its type.
func readIntegerValue(root registry.Key, path, name string) (uint64, uint32, error) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, 0, err
	}
	defer k.Close()
	return k.GetIntegerValue(name)
}

// enableLUAOn reports whether a read of EnableLUA says on: the DWORD 1,
// read without error. A missing value, another type or another number
// is not on.
func enableLUAOn(v uint64, typ uint32, err error) bool {
	return err == nil && typ == registry.DWORD && v == 1
}

// uacInForce reports whether User Account Control is in force: configured
// on (EnableLUA, enableLUAOn) and running now (RtlQueryElevationFlags; it
// is set to 1 but not yet in force until the next restart). Whatever
// can't be read is taken as not in force. Read again for every client;
// replaced by tests.
var uacInForce = func() bool {
	if !enableLUAOn(readEnableLUA()) {
		return false
	}
	f, err := elevationFlags()
	return err == nil && f&elevationUACEnabled != 0
}

// UACInForce is uacInForce, for the service's log at start.
func UACInForce() bool { return uacInForce() }

// builtinAdministrator reports whether sid is an account domain's RID 500
// (S-1-5-21-<three>-500): a built-in Administrator.
func builtinAdministrator(sid *windows.SID) bool {
	n := sid.SubAuthorityCount()
	return sid.IdentifierAuthority() == windows.SECURITY_NT_AUTHORITY && n == 5 &&
		sid.SubAuthority(0) == 21 && sid.SubAuthority(uint32(n-1)) == 500
}

func tokenUint32(tok windows.Token, class uint32) (uint32, error) {
	var v, n uint32
	if err := windows.GetTokenInformation(tok, class, (*byte)(unsafe.Pointer(&v)), 4, &n); err != nil {
		return 0, err
	}
	return v, nil
}

// integrity is the token's mandatory integrity level (its label's RID).
func integrity(tok windows.Token) (uint32, error) {
	buf := make([]byte, 128)
	var n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &buf[0], uint32(len(buf)), &n); err != nil {
		return 0, err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	sid := label.Label.Sid
	c := sid.SubAuthorityCount()
	if c == 0 {
		return 0, errors.New("no integrity level")
	}
	return sid.SubAuthority(uint32(c - 1)), nil
}

// Dial opens the channel as a client: at identification level, so a
// server that is not the service can't act as this user; then it checks
// that the pipe's owner is the service, through the open handle, before
// anything is sent; then the hellos. Errors: ErrNoService (no such
// pipe), ErrNotService (another owner: a squatted name), ErrAccessDenied
// (the pipe's access list refused this account at open, or a remote
// client), ErrNotAllowed (the service refused this operation to this
// account), ErrMemberIsAdmin (tools refused to a member who is an
// administrator), ErrBusy, ErrInUse, ErrVersionsDiffer.
func Dial(ctx context.Context, cfg DialConfig) (*os.File, error) {
	want, err := windows.StringToSid(cfg.Service)
	if err != nil {
		return nil, fmt.Errorf("the service's SID: %w", err)
	}
	full := PipePath(cfg.Pipe)
	if cfg.server != "" {
		full = `\\` + cfg.server + `\pipe\` + cfg.Pipe
	}
	path, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return nil, err
	}
	wait := cfg.Wait
	if wait <= 0 {
		wait = 5 * time.Second
	}
	deadline := time.Now().Add(wait)
	flags := uint32(windows.FILE_FLAG_OVERLAPPED | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION)
	if cfg.anonymous {
		flags = windows.FILE_FLAG_OVERLAPPED | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_ANONYMOUS
	}
	var h windows.Handle
	for {
		h, err = windows.CreateFile(path, clientAccess, 0, nil, windows.OPEN_EXISTING, flags, 0)
		if err == nil {
			break
		}
		switch {
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
			return nil, ErrNoService
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return nil, ErrAccessDenied
		case errors.Is(err, windows.ERROR_PIPE_BUSY):
			left := time.Until(deadline)
			if left <= 0 || ctx.Err() != nil {
				return nil, fmt.Errorf("the connector's channel is busy: %w", err)
			}
			_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(path)), uintptr(min(left, time.Second)/time.Millisecond))
			continue
		default:
			return nil, fmt.Errorf("the connector's channel can't be opened: %w", err)
		}
	}
	if err := checkOwner(h, want); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	f := os.NewFile(uintptr(h), full)
	_ = f.SetDeadline(time.Now().Add(helloWait))
	stop := context.AfterFunc(ctx, func() { _ = f.SetDeadline(time.Now()) })
	err = clientHandshake(f, cfg.Op, cfg.Version)
	if !stop() && err != nil {
		err = errors.Join(ctx.Err(), err)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	_ = f.SetDeadline(time.Time{})
	return f, nil
}

// checkOwner reads the owner of the pipe through the open handle (not
// by name, and not by the server's process id, which can be reused).
func checkOwner(h windows.Handle, want *windows.SID) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("the channel's owner can't be read: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("the channel's owner can't be read: %v", err)
	}
	if !windows.EqualSid(owner, want) {
		return ErrNotService
	}
	return nil
}

// holdsGroup reports whether the token lists group among its groups,
// enabled or not, deny-only included.
func holdsGroup(tok windows.Token, group *windows.SID) (bool, error) {
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return false, err
	}
	for _, g := range groups.AllGroups() {
		if windows.EqualSid(g.Sid, group) {
			return true, nil
		}
	}
	return false, nil
}
