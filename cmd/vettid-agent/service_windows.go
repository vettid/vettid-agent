//go:build windows

package main

// `vettid-agent service --name <n>`: the connector service of pairing n,
// as the service manager starts it (AGENT-PLAN §6 A3.10b;
// AGENT-SEPARATE-ACCOUNT §3, §5). It checks its own token first and
// refuses to run if it holds more than it should; then it reads the
// pairing's configuration, takes the channel's name and serves the
// member's stub, status and an administrator's pair and forget until
// it has been idle for a while, or the service manager stops it.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/filexfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/service"
)

func init() { startGrantHeld = lsaGrantHeld }

// lsaGrantHeld reads pairing n's service account's rights from the LSA
// policy, which only an elevated administrator can.
func lsaGrantHeld(n string) (held, known bool) {
	if !windows.GetCurrentThreadEffectiveToken().IsElevated() {
		return false, false
	}
	sid, err := windows.StringToSid(channel.ServiceSID(channel.ServiceName(n)))
	if err != nil {
		return false, false
	}
	r, err := runner.Rights(sid)
	if err != nil {
		return false, false
	}
	return slices.Contains(r, "SeAssignPrimaryTokenPrivilege"), true
}

// The service's exit codes beyond the self-check's (service.Code*),
// read by `status` from the service manager (chosen; not in the spec).
const (
	codeConfig    uint32 = 110 // the configuration file is missing or fails its check
	codePipeTaken uint32 = 111 // the channel's name is taken (AGENT-SEPARATE-ACCOUNT §4)
	codeChannel   uint32 = 112 // the channel or the state directory failed
	codeRunConfig uint32 = 113 // the run configuration file is refused
	codeRunPath   uint32 = 114 // a run path folder is refused
	codeRunEnv    uint32 = 115 // a run variable is refused
)

// The power events that end a sleep (WM_POWERBROADCAST's PBT_*):
// PBT_APMRESUMEAUTOMATIC always, PBT_APMRESUMESUSPEND after it when a
// person is there.
const (
	pbtResumeSuspend   = 0x7
	pbtResumeAutomatic = 0x12
)

// textServiceFromSCM answers `service` started from a command line.
const textServiceFromSCM = "vettid-agent service is started by Windows' service manager, as the installer sets it up; it can't be run from a command line."

// isWindowsService is replaced in tests.
var isWindowsService = svc.IsWindowsService

// useServiceRules is run.UseServiceRules, and openEventLog the service's
// Event Log; tests replace both to see that Execute sets the rules.
var (
	useServiceRules = runs.UseServiceRules
	openEventLog    = func(name string) (eventSink, func() error, error) {
		l, err := eventlog.Open(name)
		if err != nil {
			return nil, nil, err
		}
		return l, l.Close, nil
	}
)

func runService(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vettid-agent service --name NAME (started by the service manager only)")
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
	in, err := isWindowsService()
	if err != nil || !in {
		fmt.Fprintln(stderr, textServiceFromSCM)
		return 2
	}
	if err := svc.Run(channel.ServiceName(*name), &winService{name: *name}); err != nil {
		return 1
	}
	return 0
}

type winService struct{ name string }

// stateDir is pairing n's state directory, %ProgramData%\VettID\agent\<n>,
// from Windows' known folders (never the ProgramData variable).
func stateDir(n string) (string, error) {
	cfg, err := channel.ConfigPath(n)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(cfg), n), nil
}

func (s *winService) Execute(_ []string, reqs <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	// Runs under the service follow the separate-account rules: a run path
	// or a program passes only if no one but an administrator can change
	// it, judged on its security descriptor, not on this service's own
	// token (AGENT-PLAN §4.9). Set first, before anything can run.
	useServiceRules()
	name := channel.ServiceName(s.name)
	// The installer registers the event source (A5.5); without it the
	// entries are still written, with a generic description.
	sink, closeLog, err := openEventLog(name)
	if err != nil {
		sink = nil
	} else {
		defer closeLog()
	}
	logger := slog.New(&eventLogHandler{sink: sink, name: s.name})
	// Each refusal is logged with the code's fixed text, never an error's
	// own text (it can name the pipe, a path or a SID).
	fail := func(code uint32, privileges ...string) (bool, uint32) {
		logger.Error(refusalMessage(code, privileges), "code", code)
		return true, code
	}
	if _, err := service.SelfCheck(s.name); err != nil {
		var ce *service.CheckError
		if errors.As(err, &ce) {
			return fail(ce.Code, ce.Privileges...)
		}
		return fail(service.CodeTokenUnreadable)
	}
	// Whether User Account Control reads as in force, as Admit will judge
	// an elevated client: a fixed word, logged once at start.
	logger.Info("user account control", "status", map[bool]string{true: "in_force", false: "not_in_force"}[channel.UACInForce()])
	cfg, err := channel.ReadServiceConfig(s.name)
	if err != nil {
		return fail(codeConfig)
	}
	dir, err := stateDir(s.name)
	if err != nil {
		return fail(codeConfig)
	}
	// The run path and variables, checked by the separate-account rules
	// set above: a refused one refuses the start (AGENT-PLAN §4.9). The
	// reason names a folder or a variable, never a value.
	runSet, err := loadRunSettings(s.name)
	if err != nil {
		// The class only: the error's text names folders and files,
		// which the system log does not hold.
		var rce *runConfigError
		if !errors.As(err, &rce) {
			rce = &runConfigError{class: "run_config_file", code: codeRunConfig, err: err}
		}
		logger.Error("the run configuration is refused", "refusal", rce.class)
		return fail(rce.code)
	}
	// The channel finds the member an administrator at its admission;
	// the host is told so through adminSeen (memberFoundAdmin).
	adminSeen := make(chan struct{}, 1)
	l, err := channel.Listen(channel.ListenConfig{
		Pipe: cfg.Pipe, Owner: channel.ServiceAccount(s.name), Member: cfg.Member, Version: readVersion().Version,
		OnRefused: onRefused(logger, adminSeen),
	})
	if errors.Is(err, channel.ErrNameTaken) {
		return fail(codePipeTaken)
	}
	if err != nil {
		return fail(codeChannel)
	}
	defer l.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The run slots and runner passwords, before any client is served:
	// the live query answers from these slots, in which a slot with no
	// usable password is out of use (with none, it answers that it
	// cannot say).
	ss := openSlots(s.name, dir, channel.ServiceAccount(s.name), logger)
	defer ss.Close()
	if ss.stateRefused {
		// Before the service reports itself running: a state folder it
		// refuses is a start it refuses, said with its code.
		return fail(codeChannel)
	}
	ss.run = runSet
	h := hostWithSlots(dir, cfg, logger, ss, adminSeen)
	stopTick := ss.startTick(ctx, tidyEvery)
	defer stopTick() // before ss.Close: the tick ends first
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		for {
			select {
			case <-stopped:
				return
			case c := <-reqs:
				switch c.Cmd {
				case svc.Interrogate:
					st <- c.CurrentStatus
				case svc.Stop, svc.Shutdown:
					cancel()
				case svc.PowerEvent:
					powerEvent(h, logger, c)
				}
			}
		}
	}()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent}
	logger.Info("started")
	// Windows sends the display's state at once; if that event is lost
	// because the Running status has not reached the service manager yet,
	// nothing is missed: the next change makes the session suspect too.
	stopFollowing := followHostDisplay(ctx, logger, h, func() (func(), error) { return registerDisplayNotice(svc.StatusHandle()) })
	defer stopFollowing()
	err = h.Serve(ctx, func(ctx context.Context) (*hostConn, error) {
		c, err := l.Accept(ctx)
		if err != nil {
			return nil, err
		}
		id := c.Identity
		return &hostConn{rw: c, op: c.Op, accept: c.Accept, refuse: c.Refuse, close: c.Close, setDeadline: c.SetDeadline,
			admin: id.ElevatedAdmin && !id.UACOff && !id.MemberBuiltinAdmin, user: id.User}, nil
	})
	st <- svc.Status{State: svc.StopPending}
	switch {
	case errors.Is(err, errIdle):
		logger.Info("stopped: idle")
	case ctx.Err() != nil:
		logger.Info("stopped by the service manager")
	default:
		return fail(codeChannel)
	}
	return false, 0
}

// powerEvent makes the stub's session's access session suspect after a
// resume from sleep, or when the display's state changes (a Modern
// Standby may have begun or ended; see standby_windows.go), and logs it.
func powerEvent(h *serviceHost, logger *slog.Logger, c svc.ChangeRequest) {
	var what string
	tell := h.Resumed
	switch c.EventType {
	case pbtResumeAutomatic, pbtResumeSuspend:
		what = "resumed from sleep"
	case pbtPowerSettingChange:
		// No evidence of a sleep: the session is checked, and no
		// approval is voided for it.
		what, tell = "the display's state changed, perhaps for a standby", h.MaySleep
	default:
		return
	}
	// The session is made suspect first, then the line is written.
	if tell() {
		logger.Info(what + ": the access session is checked with the vault")
	} else {
		logger.Info(what + ": no session runs")
	}
}

func init() {
	stubStartService = startService
	stubServiceRefusal = serviceRefusal
}

// serviceRefusal: a *serviceRefusedError if pairing n's service is
// stopped with a code of its own, else nil (also when its state can't be
// read).
func serviceRefusal(n string) error {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil
	}
	defer windows.CloseServiceHandle(m)
	p, _ := windows.UTF16PtrFromString(channel.ServiceName(n))
	h, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return nil
	}
	defer windows.CloseServiceHandle(h)
	var ss windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &ss) != nil || ss.CurrentState != windows.SERVICE_STOPPED ||
		ss.Win32ExitCode != uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
		return nil
	}
	return &serviceRefusedError{code: ss.ServiceSpecificExitCode}
}

// startWait bounds how long startService waits for the service to run.
const startWait = 20 * time.Second

// startService starts pairing n's service through the service manager,
// as the member may (the installer's access list grants the member
// SERVICE_START and SERVICE_QUERY_STATUS, A5.5), and waits until it runs
// or stops. A service that stopped with a code of its own is a
// *serviceRefusedError.
func startService(n string) error {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("the service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	p, _ := windows.UTF16PtrFromString(channel.ServiceName(n))
	h, err := windows.OpenService(m, p, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return fmt.Errorf("the connector service %s: %w", channel.ServiceName(n), err)
	}
	defer windows.CloseServiceHandle(h)
	start := func() error {
		if err := windows.StartService(h, 0, nil); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return startError(n, err)
		}
		return nil
	}
	if err := start(); err != nil {
		return err
	}
	// A service that was stopping (idle) when it was started stops once
	// more; it is started again, once.
	restarted := false
	for end := time.Now().Add(startWait); ; time.Sleep(100 * time.Millisecond) {
		var ss windows.SERVICE_STATUS
		if err := windows.QueryServiceStatus(h, &ss); err != nil {
			return fmt.Errorf("the connector service's state: %w", err)
		}
		switch ss.CurrentState {
		case windows.SERVICE_RUNNING:
			return nil
		case windows.SERVICE_STOPPED:
			if ss.Win32ExitCode == uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
				return &serviceRefusedError{code: ss.ServiceSpecificExitCode}
			}
			if ss.Win32ExitCode != 0 {
				return fmt.Errorf("the connector service stopped: %w", windows.Errno(ss.Win32ExitCode))
			}
			if !restarted {
				restarted = true
				if err := start(); err != nil {
					return err
				}
				continue
			}
			// Started and already stopped again (idle): dial anyway.
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("the connector service did not start within %v", startWait)
		}
	}
}

// onRefused is the channel's OnRefused: it logs each refusal, and tells
// adminSeen (at most one waiting) of one that found the member an
// administrator. It does not block.
func onRefused(logger *slog.Logger, adminSeen chan<- struct{}) func(channel.Op, error) {
	return func(op channel.Op, err error) {
		logger.Warn("a client was refused", "op", string(op), "refusal", channel.RefusalClass(err))
		if errors.Is(err, channel.ErrMemberIsAdmin) {
			select {
			case adminSeen <- struct{}{}:
			default:
			}
		}
	}
}

// hostWithSlots is the service's host with its run slots and runner
// passwords (ss): the live query, the runners op and status all read
// them. adminSeen is told by the channel's onRefused when it finds the
// member an administrator: the host then ends the member's runs (ss's
// abortMemberRuns) and closes its kept link.
func hostWithSlots(dir string, cfg channel.ServiceConfig, logger *slog.Logger, ss *serviceSlots, adminSeen <-chan struct{}) *serviceHost {
	h := windowsHost(dir, cfg, logger, ss.slots)
	h.SetRunners = ss.setRunners
	h.RunnersStored = ss.runnersStored
	h.ClearTaskHold = ss.clearTaskHold
	h.SlotLines = ss.lines
	h.RunLine = ss.run.statusLine
	h.runs = ss
	h.AbortRuns = ss.abortMemberRuns
	h.MemberAdminSeen = adminSeen
	// The file store for git transfers' bundles: one per start of the
	// service, outliving pairings (filexfer.Open), and only while
	// transfers are offered.
	if gitTransfersOn {
		if fs, err := filexfer.Open(filepath.Join(dir, "files")); err != nil {
			logger.Warn("the file store for git transfers could not be opened; transfers are not offered", "err", err)
		} else {
			h.Files = fs
		}
	}
	h.ToolRuns = func(reqs *request.Client) mcp.Runs {
		tr := newToolRuns(ss, h, reqs, logger)
		tr.files = h.Files
		return tr
	}
	// Proxies, with no administrator check of their own at each opening:
	// as for runs, the channel checks the member when it admits it, and
	// a member found an administrator ends the MCP sessions
	// (memberFoundAdmin), which closes their proxies.
	h.ToolProxies = func(env proxyEnv, reqs *request.Client, log *slog.Logger) *toolProxies {
		env.AdminAtAdmission = true
		return newToolProxies(env, reqs, log)
	}
	h.ShareAccounts = func() (channel.SharePlan, error) { return sharePlan(ss.n, cfg.Member) }
	h.ShareOwn = connectorFolders()
	h.ShareHoldRuns = ss.shareHoldRuns
	return h
}

// sharePlan is the share op's plan for pairing n and the member's SID:
// the two run accounts' SIDs, looked up now (AGENT-PLAN A5.5a).
func sharePlan(n, member string) (channel.SharePlan, error) {
	if member == "" {
		return channel.SharePlan{}, errors.New("the pairing's configuration names no member")
	}
	p := channel.SharePlan{Member: member}
	for slot := 1; slot <= runslots.Count; slot++ {
		sid, ok, err := localSID(n, slot)
		switch {
		case err != nil:
			return channel.SharePlan{}, fmt.Errorf("slot %d's run account could not be looked up: %w", slot, err)
		case !ok:
			return channel.SharePlan{}, errShareNoRunners
		}
		p.Runners = append(p.Runners, sid.String())
	}
	return p, nil
}

// connectorFolders are the connector's own folders, which a share may not
// be, hold or be inside (AGENT-PLAN A5.5a): %ProgramData%\VettID and
// %ProgramFiles%\VettID, from Windows' known folders. One that can't be
// read is left out; the elevated client checks the folders again, by their
// final paths.
func connectorFolders() []string {
	var out []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramData, windows.FOLDERID_ProgramFiles} {
		if p, err := windows.KnownFolderPath(id, 0); err == nil {
			out = append(out, filepath.Join(p, "VettID"))
		}
	}
	return out
}

// windowsHost is the service's host for pairing state dir and its
// configuration, with slots the run slots the live query answers from
// (nil: none, and the live query answers an error).
func windowsHost(dir string, cfg channel.ServiceConfig, logger *slog.Logger, slots *runslots.Slots) *serviceHost {
	h := &serviceHost{Dir: dir, AccessMinutes: cfg.AccessMinutes, Log: logger,
		IdleStop:   time.Duration(cfg.IdleStopSeconds) * time.Second,
		Protectors: serviceProtectors(dir)}
	if slots != nil {
		h.Slots = slotsLive{slots}
	}
	return h
}
