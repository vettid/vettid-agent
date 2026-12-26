// Command vettid-agent is the VettID agent connector: an MCP server that
// runs next to an AI agent, paired with the member's vault as a device of
// role "agent" (VAULT-MESSAGING §6.7). It is being rebuilt; see
// https://github.com/vettid/vettid.org/blob/master/docs/AGENT-PLAN.md.
//
// This file holds flags and dispatch only (AGENT-PLAN §3.1).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// command is one subcommand. A nil run means the subcommand is planned
// but not yet available.
type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}

var commands = []command{
	{name: "pair", summary: "pair with your vault", run: runPair},
	{name: "mcp", summary: "run as the MCP server of an MCP client, over standard input and output", run: runMCP},
	{name: "status", summary: "show the saved pairing and access state", run: runStatus},
	{name: "forget", summary: "delete this connector's keys and state (not yet available; with --name, a connector service's)", run: runForget},
	{name: "share", summary: "give a pairing's run accounts access to a folder, or take it away (Windows, as an administrator)", run: runShare},
	{name: "install", summary: "install a pairing's connector as a service for a member account (Windows, as an administrator)", run: runInstall},
	{name: "uninstall", summary: "remove a pairing's connector service and what its install made (Windows, as an administrator)", run: runUninstall},
	{name: "service", summary: "run as a pairing's connector service (started by the system's service manager only)", run: runService},
	{name: "member-check", summary: "(internal) check a domain member's own token, run as SYSTEM by install for a moment (Windows)", run: runMemberCheck},
	{name: "runhelper", summary: "(internal) run as a pairing's run helper, the one root component (started by its socket only; Linux)", run: runRunHelper},
	{name: "checker", summary: "(internal) the administrator check's oneshot for a pairing's run helper, run as root by its unit (Linux)", run: runChecker},
	{name: "policycheck", summary: "(internal) the shared policy check's oneshot, run as root by its unit (Linux)", run: runPolicyCheck},
	{name: "run-launcher", summary: "(internal) the program the run helper starts as a runner for each run (Linux)", run: runRunLauncher},
	{name: "run-keysweep", summary: "(internal) clears a runner's keyrings; the run helper starts it as the runner between runs (Linux)", run: runRunKeySweep},
	{name: "state-wipe", summary: "(internal) overwrite and remove a pairing's state file as its connector account; run by pair and forget on Linux only", run: runStateWipe},
	{name: "version", summary: "print the version, commit and Go version", run: runVersion},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// certEnv are the variables that make Go's TLS on Unix trust other
// roots than the system's (crypto/x509): a proxy's TLS to its bound host
// trusts the system's only (AGENT-PLAN §4.9 "Tests": no flag, variable or
// file sets another root).
var certEnv = []string{"SSL_CERT_FILE", "SSL_CERT_DIR"}

// clearCertEnv removes certEnv from this process's environment, before
// anything can load the system roots (chosen; not in the spec). Windows
// reads neither, and loses nothing.
func clearCertEnv() {
	for _, n := range certEnv {
		_ = os.Unsetenv(n)
	}
}

// run dispatches args to a subcommand and returns the process exit code:
// 0 on success, 1 on failure, 2 on a usage error.
func run(args []string, stdout, stderr io.Writer) int {
	clearCertEnv()
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	name := args[0]
	switch name {
	case "help", "-h", "-help", "--help":
		usage(stdout)
		return 0
	}
	for _, c := range commands {
		if c.name != name {
			continue
		}
		if c.run == nil {
			fmt.Fprintf(stderr, "vettid-agent %s: not yet available\n", name)
			return 2
		}
		return c.run(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "vettid-agent: unknown command %q\n\n", name)
	usage(stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: vettid-agent <command> [flags]

The VettID agent connector. It is being rebuilt; some commands are not
yet available.

Commands:
`)
	for _, c := range commands {
		fmt.Fprintf(w, "  %-8s  %s\n", c.name, c.summary)
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: vettid-agent version")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	fmt.Fprint(stdout, readVersion().String())
	return 0
}
