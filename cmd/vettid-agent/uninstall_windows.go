//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
)

// Test seams for uninstall, the real calls outside tests.
var (
	uninstallRun      = installer.Uninstall
	uninstallElevated = func() bool { return windows.GetCurrentThreadEffectiveToken().IsElevated() }
)

// forgetWait bounds the forget op at uninstall: the dial, which may start
// the service, and the wipe's answer (chosen).
const forgetWait = 2 * time.Minute

// forgetService asks pairing n's service, starting it if it is stopped,
// to delete the pairing's keys and state (channel.OpForget), and returns
// its answer: an error unless it answered with exit 0 (forgotten, or
// nothing held).
func forgetService(n string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), forgetWait)
	defer cancel()
	conn, err := dialService(ctx, n, channel.OpForget)
	if err != nil {
		return "", fmt.Errorf("asking the service: %w", err)
	}
	defer conn.Close()
	d, ok := conn.(deadliner)
	if !ok {
		return "", errors.New("asking the service: the channel cannot bound its wait")
	}
	if err := d.SetDeadline(time.Now().Add(forgetWait)); err != nil {
		return "", fmt.Errorf("asking the service: %w", err)
	}
	if err := channel.SendRequest(conn, channel.Request{}); err != nil {
		return "", fmt.Errorf("asking the service: %w", err)
	}
	var out bytes.Buffer
	code, err := channel.Relay(io.LimitReader(conn, 64<<10), &out)
	answer := strings.TrimSpace(out.String())
	if err != nil {
		return answer, fmt.Errorf("reading the service's answer: %w", err)
	}
	if code != 0 {
		return answer, fmt.Errorf("the service answered: %s", answer)
	}
	return answer, nil
}

// runUninstall removes a pairing's connector service and what its install
// made (installer.Uninstall), as an administrator with full rights. It
// asks y/N unless --yes is given. The texts are chosen, not in the spec.
func runUninstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing")
	yes := fs.Bool("yes", false, "uninstall without asking to confirm")
	overwrite := fs.Bool("keys-overwrite", false, "if the service can't delete the pairing's keys, overwrite them as an administrator and go on")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: vettid-agent uninstall --name NAME [--yes] [--keys-overwrite]

Removes a pairing's connector service and everything its install made:
first the service deletes the pairing's keys and state, then the
service is stopped, the run accounts' processes are ended, and the run
accounts, the service, its configuration and its program are removed.
Run it from a prompt opened with "Run as administrator". If the keys
can't be confirmed deleted, or the service or a run can't be confirmed
stopped, nothing is removed, and it can be run again. With
--keys-overwrite, keys the service can't delete are overwritten by the
uninstall instead, and it goes on.

The vault is not told: remove the agent in the VettID app as well.

An account with a run account's name that the install's record does not
vouch for, and a run account renamed since, are left as they are and
named last. Exit status: 0, all removed; 3, removed except for what is
named last; 1, something else was left, or nothing was removed.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *name == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if !channel.ValidName(*name) {
		fmt.Fprintf(stderr, "vettid-agent uninstall: %s\n", textBadName)
		return 2
	}
	if !uninstallElevated() {
		fmt.Fprintln(stderr, "vettid-agent uninstall: "+TextNeedsAdmin)
		return 1
	}
	fmt.Fprintf(stdout, "The connector for pairing %s will be uninstalled: its keys and state are deleted, and the pairing can't be used again.\n", *name)
	if !*yes {
		fmt.Fprint(stdout, "Uninstall it? [y/N] ")
		line, _ := bufio.NewReader(installStdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Fprintln(stdout, "Nothing was removed.")
			return 1
		}
	}
	// The shared folders, as soon as they are known: a stop or a crash
	// after it doesn't lose them.
	found := func(ds []string) {
		fmt.Fprintf(stdout, "This pairing's run accounts were given access to these shared folders: %s.\n", shownFolders(ds))
	}
	u, err := uninstallRun(installer.UninstallOptions{Name: *name, Forget: forgetService, KeysOverwrite: *overwrite, SharesFound: found})
	if u.Forgot != "" {
		fmt.Fprintf(stdout, "The service answered: %s\n", u.Forgot)
	}
	if errors.Is(err, installer.ErrUninstallStopped) {
		fmt.Fprintf(stderr, "vettid-agent uninstall: %v\n", err)
		disabled := ""
		if u.Disabled {
			disabled = " The service's start is disabled."
		}
		switch {
		case u.Forgotten:
			// Forget done, then a later step stopped it.
			did := "The service deleted the pairing's keys and state"
			if strings.TrimSpace(u.Forgot) == textNothingToForget {
				did = "The service held no pairing's keys"
			}
			fmt.Fprintf(stdout, "%s; nothing else was removed yet.%s The vault still lists the agent: remove it in the VettID app. Once the reason is dealt with, run uninstall again to remove the rest.\n", did, disabled)
		case u.NotForgotten != "":
			// --keys-overwrite went on without forget, then a later
			// step stopped it before the overwrite.
			fmt.Fprintf(stdout, "The service did not confirm that it deleted the pairing's keys (%s), and this uninstall has not overwritten them. Nothing else was removed.%s Once the reason is dealt with, run uninstall again with --keys-overwrite. The vault is not told: remove the agent in the VettID app as well.\n", u.NotForgotten, disabled)
		case errors.Is(err, installer.ErrKeysNotDeleted):
			fmt.Fprintf(stdout, "It is not confirmed that the pairing's keys were deleted. Nothing else was removed.%s Once the reason is dealt with, run uninstall again; or run it with --keys-overwrite to overwrite the pairing's keys as an administrator and go on. The vault is not told: remove the agent in the VettID app as well.\n", disabled)
		default:
			fmt.Fprintf(stdout, "This uninstall removed nothing.%s Once the reason is dealt with, run uninstall again. The vault is not told: remove the agent in the VettID app as well.\n", disabled)
		}
		// The accounts it found to leave as they are, so far.
		printUntouched(stdout, *name, u)
		return 1
	}
	if u.NotForgotten != "" {
		fmt.Fprintf(stdout, "The service did not confirm that it deleted the pairing's keys (%s).\n", u.NotForgotten)
	}
	if u.Ended > 0 {
		fmt.Fprintf(stdout, "Ended %d processes of the run accounts.\n", u.Ended)
	}
	for _, r := range u.Removed {
		fmt.Fprintf(stdout, "Removed %s.\n", r)
	}
	for _, l := range u.Later {
		fmt.Fprintf(stdout, "%s is removed when the computer restarts (it is in use).\n", l)
	}
	if len(u.Later) > 0 {
		fmt.Fprintf(stdout, "Installing pairing %s again waits until then.\n", *name)
	}
	if u.Overwritten {
		fmt.Fprintln(stdout, "The pairing's keys and state were overwritten by this uninstall, not deleted by the service.")
	}
	for _, l := range u.Notes {
		fmt.Fprintln(stdout, l)
	}
	if errors.Is(err, installer.ErrUninstallLeft) {
		fmt.Fprintf(stderr, "vettid-agent uninstall: %v:\n", err)
		for _, l := range u.Left {
			fmt.Fprintf(stderr, "  %s\n", l)
		}
		fmt.Fprintln(stdout, "An administrator removes what is listed as left; running uninstall again tries again.")
		fmt.Fprintln(stdout, "The vault still lists the agent: remove it in the VettID app.")
		// Last, so that nobody misses it.
		printUntouched(stdout, *name, u)
		return 1
	}
	if errors.Is(err, installer.ErrAccountsUntouched) {
		printUntouched(stdout, *name, u)
		fmt.Fprintf(stdout, "Uninstalled the connector for pairing %s, except for what is named above. The vault still lists the agent: remove it in the VettID app.\n", *name)
		return exitAccountsUntouched
	}
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent uninstall: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Uninstalled the connector for pairing %s. The vault still lists the agent: remove it in the VettID app.\n", *name)
	return 0
}

// exitAccountsUntouched is uninstall's exit code when it went through but
// left as it was what an administrator deals with: accounts, a record
// not trusted, or entries on shared folders it can't attribute (chosen;
// not in the spec).
const exitAccountsUntouched = 3

// shownFolders is folders as uninstall's reports show them: each path
// whole, escaped, separated by "; ".
func shownFolders(ds []string) string {
	var out []string
	for _, d := range ds {
		out = append(out, installer.DisplayPath(d))
	}
	return strings.Join(out, "; ")
}

// printUntouched says which accounts uninstall left as they were, and
// what an administrator does with each (option b, GC #36358; the texts
// are chosen, not in the spec).
func printUntouched(w io.Writer, n string, u installer.Uninstalled) {
	if u.RecordUnread != "" {
		fmt.Fprintf(w, "The record of the run accounts' SIDs %s, so it vouches for no account. Rights and scheduled-task deny entries of run accounts already deleted may be left on their SIDs, which name no account.\n", u.RecordUnread)
	}
	byName := false
	for _, a := range u.Untouched {
		if a.Changed {
			// Which account has the name is not known: no command.
			then := "no account had the name any more"
			if a.Then != "" {
				byName = true
				then = "the name came to have the SID " + a.Then
			}
			fmt.Fprintf(w, "The account %s (%s) was not touched, and while uninstall ran %s, so which account has it is not known and no command is shown: an administrator checks the accounts in Computer Management, under Local Users and Groups.\n", a.Name, a.SID, then)
			continue
		}
		if a.Now == "" {
			byName = true
			why := "no record of this install says the connector made it"
			if u.RecordUnread != "" {
				why = "the record of this install's run accounts can't be trusted, so it can't be told from someone else's"
			}
			fmt.Fprintf(w, "The account %s (%s) was not touched: %s. If it is a run account of this pairing, delete it: net user %s /delete. If it isn't, give it another name.\n", a.Name, a.SID, why, a.Name)
			continue
		}
		del := fmt.Sprintf("delete it: net user \"%s\" /delete", accountOnly(a.Now))
		if !plainName(accountOnly(a.Now)) {
			del = "delete it in Computer Management, under Local Users and Groups (its name holds characters a command line could take for more than a name, so no command is shown)"
		}
		if a.During {
			fmt.Fprintf(w, "The run account the connector made as %s (%s) was renamed %s while uninstall ran, and was then left as it is: its processes were ended, and its entries on shared folders may have been taken off; its rights (to sign in as a batch job, and the denials of local, network and Remote Desktop sign-in) and its scheduled-task deny entries stay. If it is no longer in use, %s.\n", a.Name, a.SID, installer.DisplayText(a.Now), del)
			continue
		}
		fmt.Fprintf(w, "The run account the connector made as %s (%s) is now named %s, and was not touched: it keeps its rights (to sign in as a batch job, and the denials of local, network and Remote Desktop sign-in), its scheduled-task deny entries and its entries on shared folders. If it is no longer in use, %s.\n", a.Name, a.SID, installer.DisplayText(a.Now), del)
	}
	if len(u.Unattributed) > 0 {
		fmt.Fprintf(w, "Entries for an account named above, or for a run account whose SID is not known, may be left on these shared folders: %s. An administrator takes them off by hand, in each folder's Properties, Security.\n", shownFolders(u.Unattributed))
	}
	if byName {
		fmt.Fprintf(w, "Pairing %s can't be installed again while an account has one of its run accounts' names.\n", n)
	}
}

// plainName: a name of letters, digits, spaces, dots, hyphens and
// underscores only, safe to show in a command to copy.
func plainName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == ' ' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// accountOnly is a DOMAIN\name account's name, which net user takes.
func accountOnly(a string) string {
	if i := strings.LastIndexByte(a, '\\'); i >= 0 {
		return a[i+1:]
	}
	return a
}
