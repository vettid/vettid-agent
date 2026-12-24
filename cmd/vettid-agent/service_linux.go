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
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/protect"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/state"
	"github.com/vettid/vettid-agent/internal/syscred"
)

// The service's exit codes, read by the stub from systemd (Result and
// ExecMainStatus) so that it can say why the service stopped (chosen; not
// in the spec). The numbers are the Windows service's own.
const (
	codeConfig  uint32 = 110 // the configuration file is missing or fails its check
	codeSocket  uint32 = 111 // the socket systemd passed is not the pairing's channel
	codeChannel uint32 = 112 // the channel or the state folder failed
	codeKey     uint32 = 113 // the data key credential is missing or not 32 bytes
	// codeKeyUnsafe: the credential's folder or file is not as systemd makes
	// it (a link, another owner, a mode others can use, another kind of
	// file). A new key does not mend that (chosen; not in the spec).
	codeKeyUnsafe uint32 = 114
	// codeCredentials is systemd's own exit status for a unit whose
	// credentials could not be set up (EXIT_CREDENTIALS): the sealed key
	// can't be unsealed on this computer. The service never runs then; the
	// stub reads it from systemd as it does the codes above.
	codeCredentials uint32 = 243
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

// listenAdmin is what the channel's listener reads of the run helper's
// administrator check (§11.3): the member's flag, kept up to date, and
// the signal that the first answer since the start has come.
type listenAdmin struct {
	Now     *atomic.Bool
	Checked <-chan struct{}
}

// serveParts are what serveLinux takes from the system, so that tests
// give it others.
type serveParts struct {
	readConfig func(n string) (channel.ServiceConfig, error)
	stateDir   func(n string) (string, error) // the checked state folder
	accounts   func(n string, cfg channel.ServiceConfig) error
	// listen takes the channel's socket; the function closes it.
	listen func(n string, cfg channel.ServiceConfig, logger *slog.Logger, admin listenAdmin) (accept func(context.Context) (*hostConn, error), closeFn func() error, err error)
	key    func(n string, cfg channel.ServiceConfig) keyProtection
	// idleStop, if not 0, replaces the configuration's.
	idleStop time.Duration
	// clocks and resumeEvery: the suspend watcher's (resume_linux.go).
	clocks      func() (boot, mono time.Duration, err error)
	resumeEvery time.Duration
	// onHost, if set, is given the host before it serves (tests).
	onHost func(*serviceHost)
}

func productionServe(n string, logger *slog.Logger) serveParts {
	return serveParts{
		readConfig: channel.ReadServiceConfig,
		stateDir:   checkedStateDir,
		accounts: func(n string, cfg channel.ServiceConfig) error {
			return channel.CheckAccounts(n, cfg, uint32(os.Getuid()))
		},
		listen: func(n string, cfg channel.ServiceConfig, logger *slog.Logger, admin listenAdmin) (func(context.Context) (*hostConn, error), func() error, error) {
			l, err := channel.Listen(channel.ListenConfig{
				Socket: channel.SocketPath(n), MemberUID: cfg.MemberUID, Version: readVersion().Version,
				MemberAdminNow: admin.Now, Checked: admin.Checked,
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
	// Runs and --run-path folders follow the separate-account rules from
	// here on: a program passes only if no one but an administrator can
	// change it, judged on its owner and mode (AGENT-PLAN §4.9). Set
	// before anything can resolve a program.
	runs.UseServiceRules()
	cfg, err := p.readConfig(n)
	if err != nil {
		return fail(codeConfig)
	}
	key := p.key(n, cfg)
	// The data key must be there, whole, before anything else runs: no
	// state is opened and no pairing made without it, and a service whose
	// key is unreadable says so by its exit code.
	if key.Check != nil {
		if err := key.Check(); err != nil {
			if errors.Is(err, protect.ErrCredentialUnsafe) {
				return fail(codeKeyUnsafe)
			}
			return fail(codeKey)
		}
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
	lr := newLinuxRuns(n, cfg, acc, logger)
	// The member is an administrator for every tool, new connections
	// included, from the helper's `admin` result until a later `clear`
	// (AGENT-LINUX-RUNTIME §11.3).
	accept, closeListener, err := p.listen(n, cfg, logger, listenAdmin{Now: lr.memberAdmin, Checked: lr.checked})
	switch {
	case errors.Is(err, channel.ErrNotActivated):
		return fail(codeSocket)
	case err != nil:
		return fail(codeChannel)
	}
	defer closeListener()

	h := &serviceHost{
		Dir: dir, AccessMinutes: cfg.AccessMinutes, Log: logger,
		IdleStop:     time.Duration(cfg.IdleStopSeconds) * time.Second,
		Protectors:   serviceProtectors(dir),
		resolve:      key.Resolve,
		NewProtector: key.New,
		KeyLine:      key.Line,
		KeyNotPaired: key.NotPaired,
		SlotLines:    func() []string { return append(acc.lines(), lr.slotLines()...) },
		runs:         lr,
	}
	if p.idleStop != 0 {
		h.IdleStop = p.idleStop
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The member's open sessions end when a check finds an administrator,
	// and the first check is asked for at once: until it answers, the
	// member's connections wait for it (§11.3). admin.json of a later
	// part will feed this too.
	lr.onAdmin = h.endMCP
	h.MemberAdmin = lr.memberAdmin.Load
	if linuxProxiesOn {
		h.ToolProxies = linuxProxies(lr)
	}
	if p.onHost != nil {
		p.onHost(h)
	}
	go lr.startupCheck(ctx)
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

// keyProtection is the service's protector on Linux: the systemd
// credential (AGENT-LINUX-RUNTIME §5).
type keyProtection struct {
	// Resolve gives the protector of an existing state file's header: the
	// systemd credential for a header that names it, and none for any
	// other name, so that a state file of another protector is refused.
	Resolve state.Resolver
	// New gives the protector of a new pairing, and the notice about it
	// that pair shows.
	New func() (state.Protector, string, error)
	// Check reads the key once and says whether it can be read (never its
	// value); nil checks nothing.
	Check func() error
	// Line is what status says of the keys, and NotPaired what it adds
	// when there is no pairing.
	Line, NotPaired string
}

// Texts about the keys (NEW; chosen; not in the spec) beside the ones of
// AGENT-PLAN §11 in internal/syscred.
const (
	textKeysTPM = "Keys: sealed to this computer's TPM 2.0 as a systemd credential, bound to this computer."
	noticeTPM   = "Keys are bound to this computer: sealed to its TPM 2.0 as a systemd credential."
	noticeHost  = "Keys are protected by this computer's host key, not a TPM 2.0 (installed with --no-tpm): an administrator can read it, and it is not tied to this hardware."
	// textKeptAfterUnlink is status's line when there is no pairing: a
	// pairing removed on the phone leaves its sealed key (NEW).
	textKeptAfterUnlink = "If this pairing was removed from your vault, its sealed key stays on this computer until an administrator runs `vettid-agent forget --name <name>`."
	textKeysGone        = "The connector's data key can't be read. Its sealed credential may not open on this computer any more (its TPM was cleared or replaced, or the host key was removed): an administrator makes a new key and a new pairing with `vettid-agent pair --name <name> --restart`."
)

// serviceKey is the production protector of pairing n's service: the
// systemd credential, read only from $CREDENTIALS_DIRECTORY.
func serviceKey(n string, cfg channel.ServiceConfig) keyProtection {
	p := protect.NewSystemdCred(n)
	k := keyProtection{
		Resolve: func(name string) state.Protector {
			if name == protect.SystemdCredName {
				return p
			}
			return nil
		},
		Check: func() error {
			key, err := p.ReadKey()
			clear(key)
			return err
		},
		Line:      textKeysTPM,
		NotPaired: textKeptAfterUnlink,
	}
	notice := noticeTPM
	if cfg.NoTPM {
		k.Line, notice = syscred.TextHostKeyStatus, noticeHost
	}
	k.New = func() (state.Protector, string, error) {
		// The key is there now or the pairing is not started.
		if err := k.Check(); err != nil {
			return nil, "", errors.New(textKeysGone)
		}
		return p, notice, nil
	}
	return k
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

// linuxProxiesOn says whether the Linux service offers proxies. It does
// not yet: A5.6 turns Linux runs and proxies on together (AGENT-PLAN's
// dependency table). Turned on, the host's proxies are linuxProxies'.
const linuxProxiesOn = false

// linuxProxies is the Linux service's proxies for an MCP session: every
// opening first asks lr's administrator check, and opens only on a clear
// result (AGENT-LINUX-RUNTIME §11.3, §7), whatever check env carries.
func linuxProxies(lr *linuxRuns) func(proxyEnv, *request.Client, *slog.Logger) *toolProxies {
	return func(env proxyEnv, reqs *request.Client, log *slog.Logger) *toolProxies {
		env.CheckAdmin, env.AdminAtAdmission = lr.proxyCheck, false
		return newToolProxies(env, reqs, log)
	}
}
