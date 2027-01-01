//go:build linux

package main

// `vettid-agent runhelper --name <n>` (the run helper, root, started by its
// socket) and `vettid-agent run-launcher` (the helper starts it as a
// runner for each run); AGENT-LINUX-RUNTIME §6 to §9.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

const textRunHelperFromShell = "vettid-agent runhelper is started by systemd through its socket, as install sets it up; it can't be run from a command line."

func runRunHelper(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("runhelper", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing")
	fs.Usage = func() { fmt.Fprintln(stderr, "Usage: vettid-agent runhelper --name NAME (started by systemd only)") }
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
		fmt.Fprintln(stderr, textRunHelperFromShell)
		return runhelper.ExitNotUnit
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "vettid-agent runhelper runs as root only.")
		return 2
	}
	// The log carries ids and fixed words only (never a frame, argv, env,
	// cwd or a name), to standard error, which systemd sends to the
	// journal under SyslogIdentifier=.
	logger := slog.New(&eventLogHandler{sink: &journalSink{w: stderr}, name: *name})
	runhelper.SetOwnBuild(buildString(readVersion()))
	h, l, code, err := runhelper.Start(*name, logger)
	if err != nil {
		// The error's own text can name a path; the log carries the code.
		logger.Error("the run helper did not start", "code", code)
		var nr *runhelper.NotReady
		if errors.As(err, &nr) {
			nr.Answer()
		}
		return code
	}
	defer l.Close()
	defer h.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	h.StartCleanup()
	logger.Info("started")
	if err := h.Serve(ctx, l); err != nil {
		logger.Error("the run helper stopped", "code", 1)
		return 1
	}
	return 0
}

// runRunLauncher is the launcher's entry. It is started by the helper
// only: its standard streams are a run's and its descriptor 4 is the
// helper's socket.
func runRunLauncher(_ []string, _, _ io.Writer) int {
	return runhelper.RunLauncher()
}

// runRunKeySweep is the key sweeper's entry (AGENT-LINUX-RUNTIME §9, step
// 3): started by the helper as the runner, with no arguments.
func runRunKeySweep(_ []string, _, _ io.Writer) int {
	return runhelper.RunKeySweep()
}
