//go:build windows

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
)

// installStdin is where install reads the person's answer; replaced by
// tests.
var installStdin io.Reader = os.Stdin

// Test seams for install, the real calls outside tests.
var (
	installResolve = installer.ResolveMember
	installCheck   = installer.CheckMember
	installRun     = installer.Install
	installUpgrade = installer.Upgrade
	installRepair  = installer.Repair
	installProgram = func() (string, error) {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(exe)
	}
)

// runInstall installs a pairing's connector service for a member account
// (AGENT-PLAN §6 A5.5), as an administrator with full rights. The member
// is named explicitly, checked (installer.CheckMember), and confirmed: the
// account and its SID are printed, and the install asks y/N unless --yes
// is given (the lead's call e). The texts are chosen, not in the spec.
func runInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing: 1 to 32 lowercase letters, digits or hyphens")
	member := fs.String("member", "", "the standard `ACCOUNT` the agent runs in (user or COMPUTER\\user)")
	yes := fs.Bool("yes", false, "install without asking to confirm the account (it is still printed)")
	upgrade := fs.Bool("upgrade", false, "replace an installed pairing's program with this one, its state staying")
	repair := fs.Bool("repair", false, "run from the installed program: give an installed pairing's run accounts new passwords and restore their scheduled-task entries, ending a hold on its runs")
	var runPath runPathFlag
	var runEnv runEnvFlag
	fs.Var(&runPath, "run-path", "a `FOLDER` a program named without its path is also looked up in, after Windows' own; one only an administrator can change (repeat it, at most 16)")
	fs.Var(&runEnv, "run-env", "a `NAME=VALUE` variable every run is given: a setting, not a secret (repeat it, at most 32)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: vettid-agent install --name NAME --member ACCOUNT [--yes] [--run-path FOLDER]... [--run-env NAME=VALUE]...
       vettid-agent install --upgrade --name NAME
       vettid-agent install --repair --name NAME

Installs a pairing's connector as a service in an account of its own, for
the standard account the agent runs in. Run it from a prompt opened with
"Run as administrator". It makes the pairing's two run accounts and
starts the service once, to hand it their passwords; after that, the
member's agent starts it when it needs it. With --upgrade, it replaces
the program of a pairing installed already with this one, gives the run
accounts new passwords and hands them over, the pairing's state staying.
With --repair, run from the installed program, it changes no program
file: it gives the run accounts new passwords, restores their
scheduled-task entries and hands the passwords over, which ends a hold
on the pairing's runs once the service's own check passes.

--run-path and --run-env are written to the pairing's run configuration,
which only an administrator can change and only the service reads. A
run variable is for a setting a program needs; a secret comes from the
vault, never from here.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *upgrade && *repair {
		fs.Usage()
		return 2
	}
	if *upgrade || *repair {
		if *name == "" || *member != "" || *yes || fs.NArg() > 0 || len(runPath) > 0 || len(runEnv.vars) > 0 || runEnv.badForm {
			fs.Usage()
			return 2
		}
		if *repair {
			return runRepair(*name, stdout, stderr)
		}
		return runUpgrade(*name, stdout, stderr)
	}
	if *name == "" || *member == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	fail := func(text string) int {
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", text)
		return 1
	}
	if !channel.ValidName(*name) {
		fmt.Fprintf(stderr, "vettid-agent install: %q is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not a Windows device name.\n", *name)
		return 2
	}
	// The run path and variables, checked as the service checks them at
	// each start, by the separate-account rules (AGENT-PLAN §4.9), which
	// only the run path's check uses.
	if len(runPath) > 0 {
		useServiceRules()
	}
	vars, err := runEnv.get()
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent install: %v\n", err)
		return 2
	}
	rc := channel.RunConfig{RunPath: runPath, RunEnv: vars}
	set, err := checkRunSettings(rc)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent install: %v\n", err)
		return 2
	}
	// What was checked is what is written: the folders with their links
	// resolved, which the service checks again at each start.
	rc.RunPath = set.path
	if _, err := channel.MarshalRunConfig(rc); err != nil {
		fmt.Fprintf(stderr, "vettid-agent install: %v\n", err)
		return 2
	}
	m, err := installResolve(*member)
	if err != nil {
		return fail(installer.Refusal(err, *member))
	}
	if err := installCheck(m); err != nil {
		return fail(installer.Refusal(err, m.Name))
	}
	fmt.Fprintf(stdout, "The connector for pairing %s will be installed for the account %s (%s).\n", *name, m.Name, m.SID)
	if !*yes {
		fmt.Fprint(stdout, "Is this the account the agent runs in? Install it? [y/N] ")
		line, _ := bufio.NewReader(installStdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Fprintln(stdout, "Nothing was installed.")
			return 1
		}
	}
	prog, err := installProgram()
	if err != nil {
		return fail(installer.Refusal(fmt.Errorf("%w: finding this program: %v", installer.ErrInstallFailed, err), m.Name))
	}
	in, err := installRun(installer.Options{Name: *name, Member: m, Program: prog, SendRunners: sendRunners, RunnersStored: queryRunners, Run: rc})
	kept := errors.Is(err, installer.ErrRunnersNotStored) || errors.Is(err, installer.ErrRunnersUnknown)
	if err != nil && !kept {
		printNote(stdout, in.Note)
		return fail(installer.Refusal(err, m.Name))
	}
	fmt.Fprintf(stdout, "Installed the service %s, the program in %s and the configuration %s.\n", in.Service, in.ProgramDir, in.Config)
	fmt.Fprintln(stdout, runConfigLine(in.RunConfig, rc))
	if len(in.Runners) > 0 {
		fmt.Fprintf(stdout, "Made the run accounts %s.\n", strings.Join(in.Runners, " and "))
	}
	if !in.Launcher {
		fmt.Fprintf(stdout, "The launcher was not beside this program, so it was not copied: runs need it.\n")
	}
	if len(in.Shortcuts) > 0 {
		fmt.Fprintf(stdout, textShortcutsMade, filepath.Dir(in.Shortcuts[0]), *name, *name, in.Program)
	}
	if in.Note != "" {
		fmt.Fprintln(stdout, in.Note)
	}
	if err != nil {
		// Installed, but runs held or not known to work (the lead's call
		// a): it can still be paired, and the status says which.
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.Refusal(err, m.Name))
		fmt.Fprintf(stdout, "To see whether runs are held, from a prompt opened with \"Run as administrator\":\n  \"%s\" status --name %s\nIt says \"no runner passwords are stored yet\" while they are.\n", in.Program, *name)
	}
	fmt.Fprintf(stdout, "Next, pair it, from a prompt opened with \"Run as administrator\":\n  \"%s\" pair --name %s <pairing code>\n", in.Program, *name)
	if err != nil {
		return 1
	}
	return 0
}

// runUpgrade answers `install --upgrade --name <n>` (AGENT-PLAN A5.5):
// this program replaces the installed one, the state staying. The texts
// are chosen, not in the spec.
func runUpgrade(name string, stdout, stderr io.Writer) int {
	if !channel.ValidName(name) {
		fmt.Fprintf(stderr, "vettid-agent install: %q is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not a Windows device name.\n", name)
		return 2
	}
	if !uninstallElevated() {
		fmt.Fprintln(stderr, "vettid-agent install: upgrading needs an administrator: run it from a prompt opened with \"Run as administrator\".")
		return 1
	}
	prog, err := installProgram()
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent install: finding this program: %v\n", err)
		return 1
	}
	u, err := installUpgrade(installer.UpgradeOptions{Name: name, Program: prog, SendRunners: sendRunnersRestored, CheckMember: installCheck,
		Say: func(line string) { fmt.Fprintln(stdout, line) }})
	// A stop can carry a hold that stays (the start not set back): the
	// half and held outcomes are read first.
	stopped := errors.Is(err, installer.ErrUpgradeStopped) && !errors.Is(err, installer.ErrUpgradeRunsHeld) && !errors.Is(err, installer.ErrUpgradeHalf)
	if err != nil && (stopped || errors.Is(err, installer.ErrUpgradeHalf) || errors.Is(err, installer.ErrUpgradeNoStart) || errors.Is(err, installer.ErrUpgradeStopped)) {
		// Printed here, since these outcomes return below before the
		// note is.
		printNote(stdout, u.Note)
	}
	switch {
	case stopped && errors.Is(err, installer.ErrRecordUntrusted):
		// The error says what to do instead of an upgrade.
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActUpgrade))
		fmt.Fprintf(stdout, "Pairing %s was not upgraded: its program is as it was.\n", name)
		return 1
	case stopped:
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActUpgrade))
		fmt.Fprintf(stdout, "Pairing %s was not upgraded: its program is as it was. Once the reason is dealt with, run the upgrade again.\n", name)
		return 1
	case (errors.Is(err, installer.ErrUpgradeStopped) || errors.Is(err, installer.ErrUpgradeNoStart)) && errors.Is(err, installer.ErrUpgradeRunsHeld):
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActUpgrade))
		fmt.Fprintf(stdout, "Pairing %s was not upgraded: its program is as it was, but its runs stay held. Once the reason is dealt with, run the upgrade again.\n", name)
		return 1
	case errors.Is(err, installer.ErrUpgradeHalf):
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActUpgrade))
		fmt.Fprintf(stdout, "Pairing %s's upgrade failed part way: the connector's start is disabled and its runs are held. An administrator puts the files named back, or runs the upgrade again.\n", name)
		return 1
	case errors.Is(err, installer.ErrUpgradeNoStart) && !errors.Is(err, installer.ErrUpgradeRunsHeld):
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActUpgrade))
		fmt.Fprintf(stdout, "Pairing %s was not upgraded: the new program does not start as its connector, so the old one was put back and the connector is as it was.\n", name)
		return 1
	}
	for _, f := range u.Replaced {
		fmt.Fprintf(stdout, "Replaced %s.\n", f)
	}
	for _, l := range u.Later {
		fmt.Fprintf(stdout, "%s, the old version, is removed when the computer restarts (it is in use).\n", l)
	}
	printShortcutsPut(stdout, u.Shortcuts)
	if a := strings.TrimSpace(u.Answered); a != "" {
		fmt.Fprintf(stdout, "The service answered: %s\n", a)
	}
	if u.Note != "" {
		fmt.Fprintln(stdout, u.Note)
	}
	switch {
	case errors.Is(err, installer.ErrUpgradeUnknown):
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActUpgrade))
		fmt.Fprintf(stdout, "Pairing %s is upgraded, but the service's answer to the hand-over was lost, so whether it holds the run accounts' new passwords is not known. Its runs stay held: run the upgrade again.\n", name)
		return 1
	case err != nil:
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActUpgrade))
		fmt.Fprintf(stdout, "Pairing %s is upgraded, but its runs stay held. Once the reason is dealt with, run the upgrade again.\n", name)
		return 1
	}
	fmt.Fprintf(stdout, "Upgraded pairing %s. The run accounts have new passwords, their scheduled-task entries were checked again, and runs are no longer held.\n", name)
	return 0
}

// runRepair answers `install --repair --name <n>` (AGENT-PLAN A5.5 part
// 7b, the lead's call): the run accounts get new passwords and their
// scheduled-task entries are walked again, no program file changing. The
// texts are chosen, not in the spec.
func runRepair(name string, stdout, stderr io.Writer) int {
	if !channel.ValidName(name) {
		fmt.Fprintf(stderr, "vettid-agent install: %q is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit, and not a Windows device name.\n", name)
		return 2
	}
	if !uninstallElevated() {
		fmt.Fprintln(stderr, "vettid-agent install: repairing needs an administrator: run it from a prompt opened with \"Run as administrator\".")
		return 1
	}
	prog, err := installProgram()
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent install: finding this program: %v\n", err)
		return 1
	}
	u, err := installRepair(installer.RepairOptions{Name: name, Program: prog, SendRunners: sendRunnersRestored, CheckMember: installCheck,
		Say: func(line string) { fmt.Fprintln(stdout, line) }})
	if u.Regranted {
		fmt.Fprintln(stdout, "Gave the service's account back its right \"Replace a process level token\" (SeAssignPrimaryTokenPrivilege), which had been taken off.")
	}
	printShortcutsPut(stdout, u.Shortcuts)
	if a := strings.TrimSpace(u.Answered); a != "" {
		fmt.Fprintf(stdout, "The service answered: %s\n", a)
	}
	if u.Note != "" {
		fmt.Fprintln(stdout, u.Note)
	}
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent install: %s\n", installer.UpgradeErrorText(err, u.Member, installer.ActRepair))
	}
	switch {
	case err == nil:
		fmt.Fprintf(stdout, "Repaired pairing %s. The run accounts have new passwords, their scheduled-task entries were checked again, and runs are no longer held.\n", name)
		return 0
	case errors.Is(err, installer.ErrRepairHalf):
		fmt.Fprintf(stdout, "Pairing %s's repair failed part way: the connector's start is disabled and its runs are held. Once the reason is dealt with, run the repair again.\n", name)
	case errors.Is(err, installer.ErrRepairRunsHeld):
		fmt.Fprintf(stdout, "Pairing %s's runs stay held. Once the reason is dealt with, run the repair again.\n", name)
	case errors.Is(err, installer.ErrRepairStopped) && errors.Is(err, installer.ErrRecordUntrusted):
		fmt.Fprintf(stdout, "Pairing %s was not repaired: no password or file was changed, and its runs are as they were.\n", name)
	case errors.Is(err, installer.ErrRepairStopped):
		fmt.Fprintf(stdout, "Pairing %s was not repaired: no password or file was changed, and its runs are as they were. Once the reason is dealt with, run the repair again.\n", name)
	case errors.Is(err, installer.ErrRepairNoStart):
		fmt.Fprintf(stdout, "Pairing %s was not repaired: its connector does not start, so no password or file was changed and its runs are as they were.\n", name)
	case errors.Is(err, installer.ErrRepairUnknown):
		fmt.Fprintf(stdout, "Pairing %s's run accounts have new passwords, but the service's answer to the hand-over was lost, so whether it holds them is not known. Its runs stay held: run the repair again.\n", name)
	default:
		fmt.Fprintf(stdout, "Pairing %s's runs stay held. Once the reason is dealt with, run the repair again.\n", name)
	}
	return 1
}

// textShortcutsMade names the Start menu's shortcuts install made, and
// the program the consent prompt must name (AGENT-PLAN A5.5): another
// program's shortcut of the same name, in the member's own Start menu,
// asks for the same consent. (chosen; not in the spec)
const textShortcutsMade = "Made the Start menu shortcuts in %s: \"Pair %s\" and \"Forget %s\". Each asks for an administrator's consent; before giving it, select \"Show more details\" and check that the program is %s.\n"

// printShortcutsPut names the Start menu's shortcuts an upgrade or a
// repair wrote again.
func printShortcutsPut(stdout io.Writer, put []string) {
	for _, p := range put {
		fmt.Fprintf(stdout, "Wrote the Start menu shortcut %s again.\n", p)
	}
}

// printNote prints note, if there is one, on a line of its own.
func printNote(w io.Writer, note string) {
	if note != "" {
		fmt.Fprintln(w, note)
	}
}
