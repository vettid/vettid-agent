package main

// The stub and the channel's clients (AGENT-PLAN §6 A3.10a; AGENT-SEPARATE-ACCOUNT §2, §4):
// `vettid-agent mcp --name <n>` passes MCP messages between its standard
// input and output and the connector service's channel, unchanged; `pair`,
// `status` and `forget` with --name send their request and show the
// service's answer. None of them holds a key, a state file or a value, and
// the only thing they choose is the pairing, by its name: the channel's name
// comes from the configuration file only an administrator can change, and
// the service's identity from the pairing's name.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
)

// The channel, replaced in tests.
var (
	stubReadPipe = channel.ReadPipe
	stubDial     = func(ctx context.Context, cfg channel.DialConfig) (io.ReadWriteCloser, error) {
		f, err := channel.Dial(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	// stubService is the account the channel's owner must be: on Windows
	// the service's SID, on Linux the connector's system user.
	stubService = channel.ServiceAccount
)

// TextStubRunFlags answers a stub given --run-path or --run-env (AGENT-PLAN
// §11, 0.1.16).
const TextStubRunFlags = "--run-path and --run-env are set in the connector service's configuration by an administrator, not on this command."

// TextNeedsAdmin answers `pair` or `forget` with --name from the member's
// normal process, which the service refuses (chosen; not in the spec).
const TextNeedsAdmin = "This needs an administrator: start it as an administrator, as the README says."

// TextMemberIsAdminPair answers `pair` with --name from the pairing's
// member when its account is in Administrators: the service refuses it
// as it refuses it the tools (chosen; not in the spec).
const TextMemberIsAdminPair = "This account is the pairing's member and an administrator on this computer, so the connector service refuses to pair from it: its programs can get an administrator's rights without asking. Ask another administrator of this computer to run it, or take this account out of Administrators."

// TextMemberIsAdminShare refuses share from a member who is an
// administrator (chosen; not in the spec): such a member's runs are
// refused, and its programs can elevate without asking.
const TextMemberIsAdminShare = "This account is the pairing's member and an administrator on this computer, so the connector service refuses to share a folder from it: its programs can get an administrator's rights without asking, and its runs are refused. Ask another administrator of this computer to run it, or take this account out of Administrators."

// stubStartService, where set (Windows), starts pairing name's service
// and waits until it runs: the service is started on demand
// (AGENT-SEPARATE-ACCOUNT §5, question 5). It returns a
// *serviceRefusedError if the service stopped with a code of its own.
var stubStartService func(name string) error

// stubServiceRefusal, where set (Windows), returns a *serviceRefusedError
// if pairing name's service is stopped with a code of its own, else nil:
// a channel that isn't the service's (a squatted name) is said with the
// service's own reason (AGENT-PLAN A3.10b).
var stubServiceRefusal func(name string) error

// dialService opens pairing name's channel for op. If there is no channel
// (the service is stopped), it starts the service and dials again.
func dialService(ctx context.Context, name string, op channel.Op) (io.ReadWriteCloser, error) {
	pipe, err := stubReadPipe(name)
	if err != nil {
		return nil, err
	}
	cfg := channel.DialConfig{Pipe: pipe, Service: stubService(name), Op: op, Version: readVersion().Version}
	conn, err := stubDial(ctx, cfg)
	// A channel that isn't the service's (Windows), and on Linux also a
	// socket that is gone or one whose service hung up at the hello: a
	// service that refused to start has its reason in systemd's state.
	if stubServiceRefusal != nil && (errors.Is(err, channel.ErrNotService) ||
		(runtime.GOOS == "linux" && (errors.Is(err, channel.ErrNoService) || errors.Is(err, channel.ErrBadHello)))) {
		if r := stubServiceRefusal(name); r != nil {
			return nil, fmt.Errorf("%w: %w", err, r)
		}
	}
	// A service stopping when idle may close a client it had admitted
	// without answering (ErrBadHello, after the owner check passed): that
	// is retried once, like a missing channel.
	if !(errors.Is(err, channel.ErrNoService) || errors.Is(err, channel.ErrBadHello)) || stubStartService == nil {
		return conn, err
	}
	if serr := stubStartService(name); serr != nil {
		return nil, fmt.Errorf("%w: %w", channel.ErrNoService, serr)
	}
	return stubDial(ctx, cfg)
}

// serviceRefusedError: the service stopped with a code of its own (its
// self-check, its configuration, its channel), which the service manager
// keeps.
type serviceRefusedError struct{ code uint32 }

func (e *serviceRefusedError) Error() string {
	where := "Windows' Event Log (Application)"
	if runtime.GOOS == "linux" {
		where = "The system journal"
	}
	return "the connector service refused to start: " + serviceRefusalText(e.code) + ". " + where + " has an entry from it."
}

// noService is the "No service" answer for err: the generic one, which
// says to start the service or upgrade it, or for a service that refused
// its run settings (codes 113 to 115), one that says neither helps.
func noService(err error) *request.Error {
	var re *serviceRefusedError
	if errors.As(err, &re) && re.code >= 113 && re.code <= 115 {
		return mcp.RunSettingsRefused()
	}
	return mcp.NoService()
}

// errIncompatiblePrivilege is ERROR_INCOMPATIBLE_SERVICE_PRIVILEGE (1297):
// the service control manager refuses to start a service whose account
// does not hold a privilege in its required-privileges list, at once and
// with no event in the System log (measured on Windows Server 2025).
const errIncompatiblePrivilege = syscall.Errno(1297)

// missingGrantError: the service control manager refused pairing n's
// service its start because the service's account lacks a privilege the
// service requires (AGENT-PLAN A5.5): most likely the one install
// granted it, SeAssignPrimaryTokenPrivilege; the other is
// SeChangeNotifyPrivilege, which Windows gives through groups. Where the
// account's rights could be read (known), it says which. The texts are
// owed.
type missingGrantError struct {
	name        string
	err         error
	held, known bool
}

func (e *missingGrantError) Error() string {
	switch {
	case e.known && e.held:
		return "the connector service can't start: Windows refuses it because its account lacks a privilege the service requires (Windows error 1297). Its account holds the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege), so the next to check is the other privilege the service requires, \"Bypass traverse checking\" (SeChangeNotifyPrivilege), which Windows gives through groups such as Everyone: an administrator checks that policy in Local Security Policy"
	case e.known:
		return fmt.Sprintf("the connector service can't start: Windows refuses it because its account no longer holds the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege, Windows error 1297), which install gave it. An administrator gives it back by running `vettid-agent install --repair --name %s` from the installed program", e.name)
	}
	return fmt.Sprintf("the connector service can't start: Windows refuses it because its account lacks a privilege the service requires (Windows error 1297), most likely the right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege), which install gave it. An administrator gives it back by running `vettid-agent install --repair --name %s` from the installed program", e.name)
}

// startGrantHeld says whether pairing n's service account holds the
// right install gave it, read from the LSA policy; known only where it
// can be read (by an elevated administrator, on Windows).
var startGrantHeld = func(n string) (held, known bool) { return false, false }

func (e *missingGrantError) Unwrap() error { return e.err }

// startError is the stub's error for a start of pairing n's service that
// the service control manager refused with err.
func startError(n string, err error) error {
	if errors.Is(err, errIncompatiblePrivilege) {
		held, known := startGrantHeld(n)
		return &missingGrantError{name: n, err: err, held: held, known: known}
	}
	return fmt.Errorf("starting the connector service: %w", err)
}

// serviceRefusalText says why the service refused to start, by its exit
// code (chosen; not in the spec; the codes are service.Code* and
// service_windows.go's).
func serviceRefusalText(code uint32) string {
	if runtime.GOOS == "linux" {
		// The Linux service's own codes (service_linux.go); the others
		// are the Windows service's.
		switch code {
		case 110:
			return "its configuration file is missing, is not valid, or can be changed by someone other than root"
		case 111:
			return "the socket systemd gave it is not its channel's; an administrator should run the installer again"
		case 112:
			return "its channel or its state folder failed"
		case 113:
			return "its data key can't be read from the credential systemd gave it; an administrator should run `vettid-agent pair --name <name> --restart`"
		case 114:
			return "the folder or file systemd gave it for its data key is not as expected (a link, another owner, or a mode others can use); an administrator should check the unit and run the installer again, and not `pair --restart`, which does not mend it"
		case 243:
			return "systemd could not unseal its data key on this computer (the TPM was cleared or replaced, or the host key was removed); an administrator should run `vettid-agent pair --name <name> --restart`, which makes a new key and a new pairing"
		}
		return fmt.Sprintf("code %d", code)
	}
	switch code {
	case 101:
		return "it could not read its own account's token"
	case 102:
		return "it was started under an account other than its own"
	case 103:
		return "its account holds privileges beyond the two it needs; an administrator should run `vettid-agent install --upgrade`"
	case 104:
		return "its account is in the Administrators group; an administrator should remove it from that group"
	case 105:
		return "its account is in groups beyond its defaults; an administrator should remove it from them"
	case 110:
		return "its configuration file is missing, or can be changed by someone other than an administrator"
	case 111:
		return "the name of its channel is taken by another program; restart the computer, and tell your administrator if it happens again"
	case 112:
		return "its channel or its state folder failed"
	case 113:
		return "its run configuration file is refused: it is not as install wrote it, or someone other than an administrator can change it, or someone other than its service can read it. An administrator puts the file back as install made it, or uninstalls and installs the pairing again; a later version changes the run path and variables of an installed pairing"
	case 114:
		return "a folder of its run path is gone, or someone other than an administrator can now change it or a folder above it. An administrator makes the folder again, or restores its permissions, so that only an administrator can change it and the folders above it; or uninstalls the pairing and installs it again without that folder"
	case 115:
		return "a variable of its run configuration is refused, which install does not write: the file was changed after install. An administrator puts the file back as install made it, or uninstalls and installs the pairing again"
	default:
		return fmt.Sprintf("code %d", code)
	}
}

// runStub is `vettid-agent mcp --name <n>`.
func runStub(name string, verbose bool, stdout, stderr io.Writer) int {
	level := slog.LevelWarn
	if verbose {
		level = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	ctx, stop := mcpSignals(context.Background())
	defer stop()
	conn, err := dialService(ctx, name, channel.OpMCP)
	switch {
	case err == nil:
	case errors.Is(err, channel.ErrInUse):
		fmt.Fprintf(stderr, "vettid-agent mcp: %v\n", err)
		return 1
	case errors.Is(err, channel.ErrVersionsDiffer):
		return serveUnavailable(ctx, mcp.VersionsDiffer(), err, logger, stdout, stderr)
	case errors.Is(err, channel.ErrAccessDenied):
		// Another user of the computer, or an administrator not elevated.
		return serveUnavailable(ctx, mcp.AccessDenied(), err, logger, stdout, stderr)
	case errors.Is(err, channel.ErrMemberIsAdmin):
		return serveUnavailable(ctx, mcp.MemberIsAdmin(), err, logger, stdout, stderr)
	case errors.Is(err, channel.ErrNotAllowed):
		// The service refused tools to this account: not the member.
		return serveUnavailable(ctx, mcp.NotTheMember(), err, logger, stdout, stderr)
	case errors.Is(err, channel.ErrBusy):
		fmt.Fprintf(stderr, "vettid-agent mcp: %v\n", err)
		return 1
	default:
		// No channel, a configuration file that fails its check, or a
		// channel that isn't the service's: "No service". The connector
		// never runs in this process instead.
		return serveUnavailable(ctx, noService(err), err, logger, stdout, stderr)
	}
	return pump(ctx, conn, mcpIn, stdout, stderr, stubGitFiles(name))
}

// stubGit is what the stub's git part needs (stubgit.go): the channel's
// file operation, and the member's folder for fetched bundles.
type stubGit struct {
	dialFile func(ctx context.Context) (io.ReadWriteCloser, error)
	dir      string
}

// stubGitFiles is pairing name's: the file operation on its channel, and
// <the member's cache>/VettID/agent/<name>/bundles.
func stubGitFiles(name string) stubGit {
	dir := ""
	if c, err := os.UserCacheDir(); err == nil {
		dir = filepath.Join(c, "VettID", "agent", name, "bundles")
	}
	return stubGit{dir: dir, dialFile: func(ctx context.Context) (io.ReadWriteCloser, error) {
		return dialService(ctx, name, channel.OpFile)
	}}
}

// serveUnavailable answers the MCP client itself: the usual tools, each
// answered with e. The text goes to standard error once, with why.
func serveUnavailable(ctx context.Context, e *request.Error, why error, logger *slog.Logger, stdout, stderr io.Writer) int {
	fmt.Fprintf(stderr, "vettid-agent mcp: %s (%v)\n", e.Text, why)
	srv := mcp.New(mcp.Options{Unavailable: e, Version: readVersion().Version, Log: logger, InService: true})
	if err := srv.Serve(ctx, mcpIn, stdout); err != nil && ctx.Err() == nil {
		logger.Warn("MCP input failed", "err", "read error")
	}
	return 1
}

// pump passes the MCP client's messages to the service and the service's
// to the client until the client closes standard input (the stub then
// closes the channel and exits 0), the service closes the channel (exit
// 1), or a signal. Lines pass byte for byte, except a git transfer's
// bundle, which the stub hands over by reference (stubgit.go).
func pump(ctx context.Context, conn io.ReadWriteCloser, in io.Reader, out, stderr io.Writer, git stubGit) int {
	if !gitTransfersOn {
		return pumpPlain(ctx, conn, in, out, stderr)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer conn.Close()
	g := newGitStub(git.dialFile, git.dir, conn, out)
	g.tidy(time.Now())
	inDone := make(chan struct{})
	outDone := make(chan error, 1)
	go func() {
		_ = g.fromClient(ctx, in)
		close(inDone)
	}()
	go func() {
		err := g.fromService(ctx, conn)
		if errors.Is(err, io.EOF) {
			err = nil
		}
		outDone <- err
	}()
	select {
	case <-inDone:
		return 0
	case <-ctx.Done():
		return 0
	case err := <-outDone:
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent mcp: the connector service's channel failed: %v\n", err)
		} else {
			fmt.Fprintln(stderr, "vettid-agent mcp: the connector service closed the channel")
		}
		return 1
	}
}

// runChannelCommand is `pair`, `status` or `forget` with --name: it opens
// the channel, then sends the request req builds (pair reads the code
// only once the service has answered), and shows the service's answer on
// out, returning the service's exit code.
func runChannelCommand(cmd, name string, op channel.Op, req func() (channel.Request, error), out, stderr io.Writer) int {
	fail := func(text string) int {
		fmt.Fprintf(stderr, "vettid-agent %s: %s\n", cmd, text)
		return 1
	}
	ctx, stop := mcpSignals(context.Background())
	defer stop()
	conn, err := dialService(ctx, name, op)
	if err != nil {
		return dialFailed(cmd, op, err, stderr)
	}
	defer conn.Close()
	r, err := req()
	if err != nil {
		return fail(err.Error())
	}
	if err := channel.SendRequest(conn, r); err != nil {
		return fail(fmt.Sprintf("the connector service's channel failed: %v", err))
	}
	code, err := channel.Relay(conn, out)
	if err != nil {
		return fail(err.Error())
	}
	return code
}

// dialFailed says why the channel could not be opened for cmd (op) and
// returns its exit code.
func dialFailed(cmd string, op channel.Op, err error, stderr io.Writer) int {
	failWith := func(text string) int {
		fmt.Fprintf(stderr, "vettid-agent %s: %s\n", cmd, text)
		return 1
	}
	switch {
	case errors.Is(err, channel.ErrVersionsDiffer):
		return failWith(mcp.TextVersionsDiffer)
	case errors.Is(err, channel.ErrAccessDenied):
		return failWith(mcp.TextAccessDenied)
	case errors.Is(err, channel.ErrMemberIsAdmin) && op == channel.OpPair:
		return failWith(TextMemberIsAdminPair)
	case errors.Is(err, channel.ErrMemberIsAdmin) && op == channel.OpShare:
		return failWith(TextMemberIsAdminShare)
	case errors.Is(err, channel.ErrMemberIsAdmin):
		return failWith(mcp.TextMemberIsAdmin)
	case errors.Is(err, channel.ErrNotAllowed) && (op == channel.OpPair || op == channel.OpForget || op == channel.OpShare):
		return failWith(TextNeedsAdmin)
	case errors.Is(err, channel.ErrNotAllowed):
		return failWith(mcp.TextNotTheMember)
	case errors.Is(err, channel.ErrInUse), errors.Is(err, channel.ErrBusy):
		return failWith(err.Error())
	default:
		fmt.Fprintf(stderr, "vettid-agent %s: %s (%v)\n", cmd, noService(err).Text, err)
		return 1
	}
}

// textBadName answers a pairing's name that isn't valid.
const textBadName = "--name: a pairing's name is 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit."

// flagGiven reports whether args hold one of the flags named (as -f, --f,
// -f=v or --f=v), before any "--".
func flagGiven(args []string, names ...string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		f := strings.TrimLeft(a, "-")
		if len(f) == len(a) || len(a)-len(f) > 2 {
			continue
		}
		f, _, _ = strings.Cut(f, "=")
		for _, n := range names {
			if f == n {
				return true
			}
		}
	}
	return false
}

// runFlagGiven: --run-path or --run-env, which a stub refuses with its own
// text rather than as an unknown flag.
func runFlagGiven(args []string) bool { return flagGiven(args, "run-path", "run-env") }

func nameGiven(args []string) bool { return flagGiven(args, "name") }

// noRequest is the request of status and forget.
func noRequest() (channel.Request, error) { return channel.Request{}, nil }

// onlyName checks a command given --name: no flag but name and the ones
// allowed, at most maxArgs arguments, and a valid name. It returns 0, or
// the exit code once it said why.
func onlyName(fs *flag.FlagSet, cmd, name string, stderr io.Writer, maxArgs int, allowed ...string) int {
	other := ""
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "name" && !slices.Contains(allowed, f.Name) && other == "" {
			other = f.Name
		}
	})
	if other != "" {
		fmt.Fprintf(stderr, "vettid-agent %s: --%s can't be used with --name: the connector service has the pairing's settings\n", cmd, other)
		return 2
	}
	if fs.NArg() > maxArgs {
		fs.Usage()
		return 2
	}
	if !channel.ValidName(name) {
		fmt.Fprintf(stderr, "vettid-agent %s: %s\n", cmd, textBadName)
		return 2
	}
	return 0
}

// pumpPlain is the pump while transfers are off: both ways byte for
// byte, nothing read, held back or timed, the bundles folder untouched.
func pumpPlain(ctx context.Context, conn io.ReadWriteCloser, in io.Reader, out, stderr io.Writer) int {
	defer conn.Close()
	inDone := make(chan struct{})
	outDone := make(chan error, 1)
	go func() {
		_, _ = io.Copy(conn, in)
		close(inDone)
	}()
	go func() {
		_, err := io.Copy(out, conn)
		outDone <- err
	}()
	select {
	case <-inDone:
		return 0
	case <-ctx.Done():
		return 0
	case err := <-outDone:
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent mcp: the connector service's channel failed: %v\n", err)
		} else {
			fmt.Fprintln(stderr, "vettid-agent mcp: the connector service closed the channel")
		}
		return 1
	}
}
