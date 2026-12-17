package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/state"
)

// Standard input for the code, replaced in tests.
var (
	codeIn         io.Reader = os.Stdin
	codeInTerminal           = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	// pairOptions lets tests adjust the pairing options (the HTTP client
	// and clock); nil in the binary.
	pairOptions func(*pairing.Options)
	// pairKeyStep, set on Linux, is the elevated pair's key steps
	// (keysteps_linux.go), run once the code is checked and before the
	// service is asked to pair. It reports whether it ran (it does not for
	// a caller that is not root, whom the service refuses) and its exit
	// code, which is not 0 when pair must stop. release gives up the
	// pairing's lock, which stays held through the exchange with the
	// service, and is called on every path.
	pairKeyStep func(name string, restart bool, out io.Writer) (ran bool, rc int, release func())
	// pairExchange is the console exchange with the service; tests replace it.
	pairExchange = runChannelCommand
)

const pairUsage = `Usage: vettid-agent pair --state-dir DIR [flags] [CODE]
       vettid-agent pair --name NAME [--label LABEL] [--relay HOST] [--restart] [CODE]

Pairs this connector with your vault as an agent. On your phone, open
Devices & agents and choose Pair an agent, then give the code it shows
(XXXX-XXXX), or the link it shows under "Show a link instead": as CODE,
or typed or pasted when asked, or on standard input. If the phone shows
a relay under the code, give it with --relay. A CODE on the command
line can be seen by other users of this computer while the command
runs; typing it when asked avoids that.

Each MCP client gets its own state directory, and so its own pairing.

With --name, the pairing is that of a connector service in an account
of its own; it needs an administrator.

Flags:
`

func runPair(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of a pairing whose connector runs as a service (instead of --state-dir; needs an administrator)")
	dir := fs.String("state-dir", "", "the state `DIR`ectory for this MCP client's pairing (required without --name)")
	label := fs.String("label", "", "the `LABEL` your phone shows for this agent (default \"Agent on <host name>\")")
	usePass := fs.Bool("passphrase", false, "protect the keys with a passphrase (not bound to this computer) instead of the computer's TPM, Keychain or DPAPI")
	relayFlag := fs.String("relay", "", "the relay `HOST` your phone shows under the code, if it shows one (default relay.vettid.org; a link ignores it)")
	wait := fs.Bool("wait-key", false, waitKeyUsage)
	restart := fs.Bool("restart", false, "discard what the state directory holds (an unfinished or completed pairing, or a file that does not open) and pair again")
	prot := &pairing.Protectors{}
	prot.Source.AddFlags(fs)
	fs.Usage = func() {
		fmt.Fprint(stderr, pairUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	// With --wait-key the window stays open after a refusal too.
	if *wait && *name != "" {
		defer waitKey(stderr)
	}
	if *name != "" {
		// The elevated command makes the member type sudo's password: its
		// caching window is closed when it starts and before it exits.
		dropSudoTicket()
		defer dropSudoTicket()
	}
	relay := ""
	if *relayFlag != "" {
		// Checked before the code is read: a --relay with no canonical
		// form is refused with nothing sent.
		r, err := pairing.CanonicalRelay(*relayFlag)
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent pair: %v\n", err)
			return 1
		}
		relay = r
	}
	code := func() (string, error) { return readPairingCode(fs, stderr) }
	if *name != "" {
		if rc := onlyName(fs, "pair", *name, stderr, 1, "label", "relay", "restart", "wait-key"); rc != 0 {
			return rc
		}
		if *label != "" {
			if err := pairing.CheckName(*label); err != nil {
				fmt.Fprintf(stderr, "vettid-agent pair: --label: %v\n", err)
				return 1
			}
		}
		// The program's own path first, before the code is asked for, its
		// links resolved (chosen; not in the spec). The check is the path
		// the consent prompt showed: this line only repeats it.
		if exe, err := os.Executable(); err == nil {
			if real, err := filepath.EvalSymlinks(exe); err == nil {
				exe = real
			}
			fmt.Fprintf(stderr, "This is %s.\n", exe)
		}
		// The service pairs. This command reads the code first, before it
		// opens the channel: nothing is typed while the service holds a
		// stub's session off for it, and the service's request deadline
		// never meets a person still pasting. The code is sent once
		// (AGENT-PLAN §4.7: never stored or logged).
		c, err := code()
		if err == nil && strings.TrimSpace(c) == "" {
			err = errors.New("no pairing code was given")
		}
		if err == nil {
			// The code's form is checked here, before the channel opens: a
			// mistyped or expired code then never ends the agent's session,
			// which the service does before it pairs. The service checks
			// it again. A short code's form is all that can be checked
			// before the redeem.
			sc, serr := pairing.ParseShortCode(c)
			switch {
			case serr == nil:
				sc.Wipe()
			case !errors.Is(serr, pairing.ErrNotShortCode):
				err = serr
			default:
				_, err = pairing.ParseCode(c, time.Now())
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent pair: %v\n", err)
			return 1
		}
		if pairKeyStep != nil {
			ran, rc, release := pairKeyStep(*name, *restart, stderr)
			if release != nil {
				defer release()
			}
			if ran && rc != 0 {
				return rc
			}
		}
		return pairExchange("pair", *name, channel.OpPair, func() (channel.Request, error) {
			return channel.Request{Code: c, Label: *label, Restart: *restart, Relay: relay}, nil
		}, stderr, stderr)
	}
	if *dir == "" || fs.NArg() > 1 || *wait {
		fs.Usage()
		return 2
	}
	prot.Passphrase = *usePass
	prot.Dir = *dir
	defer prot.Clear()
	// A passphrase from a descriptor is read before the state directory
	// is opened (protect.PassphraseSource).
	if prot.Source.FD >= 0 {
		pass, err := prot.Source.Read("", false)
		if err != nil {
			fmt.Fprintf(stderr, "vettid-agent pair: %v\n", err)
			return 1
		}
		prot.Pass = pass
	}
	store, err := state.Open(*dir)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent pair: %v\n", err)
		return 1
	}
	defer store.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := pairing.Options{
		Store:         store,
		Resolve:       prot.Resolve,
		ResolveErr:    prot.ResolveErr,
		AllProtectors: protect.All(*dir),
		Protector:     prot.New,
		Code:          code,
		CodeGiven:     fs.NArg() == 1,
		// A resume does not read standard input; say so when it may
		// hold a code.
		CodeOnStdin:      fs.NArg() == 0 && !codeInTerminal(),
		PassphraseChosen: *usePass,
		Restart:          *restart,
		Name:             *label,
		Relay:            relay,
		Out:              stderr,
	}
	if pairOptions != nil {
		pairOptions(&o)
	}
	if err := pairing.Pair(ctx, o); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

// readPairingCode reads the pairing code: CODE, or pasted at a prompt, or
// standard input.
func readPairingCode(fs *flag.FlagSet, stderr io.Writer) (string, error) {
	if fs.NArg() == 1 {
		return fs.Arg(0), nil
	}
	fmt.Fprintln(stderr, pairing.TextStartCode)
	if codeInTerminal() {
		fmt.Fprint(stderr, "Code: ")
		line, err := bufio.NewReaderSize(codeIn, 4096).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no pairing code was given")
		}
		return line, nil
	}
	b, err := io.ReadAll(io.LimitReader(codeIn, pairing.MaxCodeInput+1))
	if err != nil {
		return "", errors.New("could not read the pairing code from standard input")
	}
	return string(b), nil
}
