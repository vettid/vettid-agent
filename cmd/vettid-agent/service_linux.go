//go:build linux

package main

// `vettid-agent service --name <n>`: the connector service of pairing n on
// Linux, as systemd starts it on demand through the pairing's socket
// (AGENT-LINUX-RUNTIME §3, §4; AGENT-PLAN A5.6; AGENT-SEPARATE-ACCOUNT
// §3, §5). It takes the activated socket, reads the pairing's
// configuration, checks that its accounts are kept apart, and serves the
// member's stub, status and root's pair and forget until it has been idle
// for a while (it then exits 0 and the socket starts it again), or
// systemd stops it.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/state"
)

// The service's exit codes, read by the stub from systemd (Result and
// ExecMainStatus) so that it can say why the service stopped (chosen; not
// in the spec). The numbers are the Windows service's own.
const (
	codeConfig  uint32 = 110 // the configuration file is missing or fails its check
	codeSocket  uint32 = 111 // the socket systemd passed is not the pairing's channel
	codeChannel uint32 = 112 // the channel or the state folder failed
)

// StateRoot is the folder systemd's StateDirectory=vettid-agent/<n> makes
// the pairing's state folder in.
const stateRoot = "/var/lib/vettid-agent"

// textServiceFromSystemd answers `service` started from a command line
// (NEW text, owed: the counterpart of the Windows service's).
const textServiceFromSystemd = "vettid-agent service is started by systemd through its socket, as install sets it up; it can't be run from a command line."

// socketActivated says whether systemd started this process with the
// socket activated: LISTEN_PID names this process and LISTEN_FDS is 1. It
// only looks: channel.Listen takes the variables and checks the
// descriptor. Replaced in tests.
var socketActivated = func() bool {
	return os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) && os.Getenv("LISTEN_FDS") == "1"
}

func runService(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vettid-agent service --name NAME (started by systemd only)")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || !channel.ValidName(*name) {
		fs.Usage()
		return 2
	}
	if !socketActivated() {
		fmt.Fprintln(stderr, textServiceFromSystemd)
		return 2
	}
	logger := slog.New(&eventLogHandler{sink: &journalSink{w: stderr}, name: *name})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return serveLinux(ctx, *name, logger, productionServe(*name, logger))
}

// serveParts are what serveLinux takes from the system, so that tests
// give it others.
type serveParts struct {
	readConfig func(n string) (channel.ServiceConfig, error)
	stateDir   func(n string) (string, error) // the checked state folder
	accounts   func(n string, cfg channel.ServiceConfig) error
	// listen takes the channel's socket; the function closes it.
	listen func(n string, cfg channel.ServiceConfig, logger *slog.Logger) (accept func(context.Context) (*hostConn, error), closeFn func() error, err error)
	key    func(dir string, cfg channel.ServiceConfig) keyProtection
	// idleStop, if not 0, replaces the configuration's.
	idleStop time.Duration
	// clocks and resumeEvery: the suspend watcher's (resume_linux.go).
	clocks      func() (boot, mono time.Duration, err error)
	resumeEvery time.Duration
}

func productionServe(n string, logger *slog.Logger) serveParts {
	return serveParts{
		readConfig: channel.ReadServiceConfig,
		stateDir:   checkedStateDir,
		accounts: func(n string, cfg channel.ServiceConfig) error {
			return channel.CheckAccounts(n, cfg, uint32(os.Getuid()))
		},
		listen: func(n string, cfg channel.ServiceConfig, logger *slog.Logger) (func(context.Context) (*hostConn, error), func() error, error) {
			l, err := channel.Listen(channel.ListenConfig{
				Socket: channel.SocketPath(n), MemberUID: cfg.MemberUID, Version: readVersion().Version,
				OnRefused: func(op channel.Op, err error) {
					logger.Warn("a client was refused", "op", string(op), "refusal", channel.RefusalClass(err))
				},
			})
			if err != nil {
				return nil, nil, err
			}
			return func(ctx context.Context) (*hostConn, error) {
				c, err := l.Accept(ctx)
				if err != nil {
					return nil, err
				}
				return &hostConn{rw: c, op: c.Op, accept: c.Accept, refuse: c.Refuse, close: c.Close, setDeadline: c.SetDeadline}, nil
			}, l.Close, nil
		},
		key:         serviceKey,
		clocks:      bootAndMonotonic,
		resumeEvery: time.Second,
	}
}

// serveLinux is the service's life: it returns the process's exit code,
// 0 after an idle stop or a stop by systemd, or one of the codes above
// after a refusal to run, which it logs with the code's fixed text and
// never an error's own (which can name a path).
func serveLinux(ctx context.Context, n string, logger *slog.Logger, p serveParts) int {
	fail := func(code uint32) int {
		logger.Error(refusalMessage(code, nil), "code", code)
		return int(code)
	}
	cfg, err := p.readConfig(n)
	if err != nil {
		return fail(codeConfig)
	}
	dir, err := p.stateDir(n)
	if err != nil {
		return fail(codeChannel)
	}
	// The accounts check at each start. A failure does not stop the
	// service: pair, forget and status still work, and status says why
	// runs and proxies are refused (§4).
	acc := newAccountsState(n, p.accounts(n, cfg))
	if acc.err != nil {
		logger.Warn("runs and proxies are refused", "code", acc.code())
	}
	accept, closeListener, err := p.listen(n, cfg, logger)
	switch {
	case errors.Is(err, channel.ErrNotActivated):
		return fail(codeSocket)
	case err != nil:
		return fail(codeChannel)
	}
	defer closeListener()

	key := p.key(dir, cfg)
	h := &serviceHost{
		Dir: dir, AccessMinutes: cfg.AccessMinutes, Log: logger,
		IdleStop:     time.Duration(cfg.IdleStopSeconds) * time.Second,
		Protectors:   serviceProtectors(dir),
		resolve:      key.Resolve,
		NewProtector: key.New,
		SlotLines:    acc.lines,
	}
	if p.idleStop != 0 {
		h.IdleStop = p.idleStop
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	logger.Info("started")
	stopFollowing := followResume(ctx, logger, p.clocks, p.resumeEvery, func() { h.Resumed() })
	defer stopFollowing()
	err = h.Serve(ctx, accept)
	switch {
	case errors.Is(err, errIdle):
		logger.Info("stopped: idle")
		return 0
	case ctx.Err() != nil:
		logger.Info("stopped by systemd")
		return 0
	}
	return fail(codeChannel)
}

// checkedStateDir is pairing n's state folder, which systemd made with
// StateDirectory= (AGENT-LINUX-RUNTIME §4): a folder, not a link, owned
// by this account with mode 0700, or the service refuses to run.
func checkedStateDir(n string) (string, error) {
	return checkStateDirAt(filepath.Join(stateRoot, n), uint32(os.Getuid()), true)
}

// checkStateDirAt checks dir; with walk, every folder above it too, as
// the configuration's folders are: root's, with no group or other write.
func checkStateDirAt(dir string, uid uint32, walk bool) (string, error) {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return "", fmt.Errorf("the state folder can't be read: %w", err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		return "", errors.New("the state folder is not a folder")
	case st.Uid != uid:
		return "", errors.New("the state folder is not this account's")
	case st.Mode&0o7777 != 0o700:
		return "", errors.New("the state folder's mode is not 0700")
	}
	if walk {
		if err := channel.CheckRootFolders(filepath.Dir(dir)); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// keyProtection is the service's protector on Linux: the seam where the
// systemd credential protector comes (AGENT-LINUX-RUNTIME §5, a later
// part of A5.6).
type keyProtection struct {
	// Resolve gives the protector of an existing state file's header.
	Resolve state.Resolver
	// New gives the protector of a new pairing.
	New func() (state.Protector, string, error)
}

// errKeyLater is what the service's protector answers in this part.
var errKeyLater = errors.New("the data key comes with part 2")

// serviceKey is the production protector: none yet. Nothing is sealed or
// read here, so no pairing can be made and no state file opened; forget
// still removes files.
func serviceKey(string, channel.ServiceConfig) keyProtection {
	return keyProtection{
		Resolve: func(string) state.Protector { return nil },
		New:     func() (state.Protector, string, error) { return nil, "", errKeyLater },
	}
}

// journalSink writes the service's log to standard error, which systemd
// sends to the journal under SyslogIdentifier=, with the priority prefix
// journald reads ("<3>").
type journalSink struct{ w io.Writer }

func (j *journalSink) line(prio int, msg string) error {
	// One line each, whatever the message holds.
	msg = strings.NewReplacer("\n", " ", "\r", " ").Replace(msg)
	_, err := fmt.Fprintf(j.w, "<%d>%s\n", prio, msg)
	return err
}

func (j *journalSink) Info(_ uint32, msg string) error    { return j.line(6, msg) }
func (j *journalSink) Warning(_ uint32, msg string) error { return j.line(4, msg) }
func (j *journalSink) Error(_ uint32, msg string) error   { return j.line(3, msg) }
