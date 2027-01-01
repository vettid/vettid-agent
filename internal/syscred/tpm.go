package syscred

import (
	"errors"
	"fmt"
	"strings"
)

// What `systemd-creds has-tpm2` says (AGENT-LINUX-RUNTIME §5, "The TPM
// check"). Its first line is yes, no or partial; the lines after it
// start with + or - and name what was found: firmware, driver, system,
// subsystem, libraries and (in later versions) device. The exit code is
// a bitmask of what is missing, so it is read only to check that it
// agrees with the first line.

// Kind is what the check found.
type Kind int

const (
	// TPMUsable: systemd can use a TPM 2.0 ("yes").
	TPMUsable Kind = iota
	// TPMNone: neither firmware nor driver reports one.
	TPMNone
	// TPMTrial: the driver is there and the firmware does not report a
	// TPM (after a legacy-BIOS boot, say): only a trial seal tells.
	TPMTrial
	// TPMNoLibraries: a TPM that systemd can't use for want of the TPM 2.0
	// libraries.
	TPMNoLibraries
	// TPMNoSystem: a TPM that this systemd was built without support for.
	TPMNoSystem
	// TPMUnusable: the firmware reports a TPM and the kernel has no driver
	// for it (chosen; not in the spec: the note names no case).
	TPMUnusable
	// TPMIncomplete: the firmware, driver, system and libraries are all
	// found, and the subsystem or the device is not: systemd reports the
	// TPM incomplete (chosen; not in the spec).
	TPMIncomplete
	// TPMUnreadable: the output is not one this reads, or its first line
	// and its other lines disagree.
	TPMUnreadable
	// TPMLibrariesUnknown: systemd 252 or 253, whose report has no
	// "libraries" line, shows a sign of a TPM (yes, +firmware or +driver).
	// Whether its libraries are there is not known, so only a trial seal
	// tells; a failed seal stops, and never lets the host key or --no-tpm
	// through.
	TPMLibrariesUnknown
)

func (k Kind) String() string {
	return [...]string{"usable", "none", "trial", "no-libraries", "no-system", "unusable", "incomplete", "unreadable", "libraries-unknown"}[k]
}

// maxHasTPM2Output bounds the output that is read: the real one is a few
// hundred bytes (chosen; not in the spec).
const maxHasTPM2Output = 4096

// ClassifyHasTPM2 is ClassifyHasTPM2Systemd for a systemd whose version is
// not known: every line of the report, libraries included, is required.
func ClassifyHasTPM2(stdout string, exit int) Kind { return ClassifyHasTPM2Systemd(stdout, exit, 0) }

// librariesLineOptional says whether a report of this systemd may lack the
// "libraries" line: the source of systemd 252 and 253 has none, and 254 and
// later have it (AGENT-LINUX-RUNTIME §5).
func librariesLineOptional(systemd int) bool { return systemd == 252 || systemd == 253 }

// ClassifyHasTPM2Systemd reads `systemd-creds has-tpm2`'s standard output
// and exit code, of a systemd of the version given (0: not known). It fails
// closed: anything it can not read is TPMUnreadable, never TPMNone. The
// "libraries" line may be missing only on systemd 252 and 253, where it
// means unknown, not absent: with a sign of a TPM the answer is
// TPMLibrariesUnknown.
func ClassifyHasTPM2Systemd(stdout string, exit int, systemd int) Kind {
	if len(stdout) > maxHasTPM2Output {
		return TPMUnreadable
	}
	lines := strings.Split(strings.ReplaceAll(stdout, "\r", ""), "\n")
	// Blank lines at the end are the output's end; none in the middle.
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return TPMUnreadable
	}
	first := lines[0]
	found := map[string]byte{}
	for _, l := range lines[1:] {
		// An indented line is a detail of the line before it (systemd 259
		// lists the libraries it found under "libraries").
		if len(l) > 0 && (l[0] == ' ' || l[0] == '\t') && strings.TrimSpace(l) != "" {
			continue
		}
		if len(l) < 2 || (l[0] != '+' && l[0] != '-') {
			return TPMUnreadable
		}
		fields := strings.Fields(l[1:])
		if len(fields) == 0 {
			return TPMUnreadable
		}
		if _, dup := found[fields[0]]; dup {
			return TPMUnreadable
		}
		found[fields[0]] = l[0]
	}
	fw, drv, sys, lib := found["firmware"], found["driver"], found["system"], found["libraries"]
	switch first {
	case "yes", "no", "partial":
	default:
		return TPMUnreadable
	}
	// Every report has all of these lines: one that lacks any is cut short,
	// whatever its first line says (chosen; not in the spec). The device
	// line is newer than the others and is not required.
	libMissing := false
	for _, name := range []string{"firmware", "driver", "system", "subsystem", "libraries"} {
		if found[name] == 0 {
			if name == "libraries" && librariesLineOptional(systemd) {
				libMissing = true
				continue
			}
			return TPMUnreadable
		}
	}
	// No firmware and no driver is no TPM, and a device after that
	// contradicts it.
	if fw == '-' && drv == '-' && found["device"] == '+' {
		return TPMUnreadable
	}
	switch first {
	case "yes":
		if exit != 0 {
			return TPMUnreadable
		}
		for _, name := range []string{"firmware", "driver", "system", "libraries", "subsystem", "device"} {
			if found[name] == '-' {
				return TPMUnreadable
			}
		}
		if libMissing {
			return TPMLibrariesUnknown
		}
		return TPMUsable
	case "no":
		if exit == 0 || fw != '-' || drv != '-' {
			return TPMUnreadable
		}
		return TPMNone
	}
	// partial
	if exit == 0 {
		return TPMUnreadable
	}
	switch {
	case drv == '-' && fw == '-':
		// "partial" because only the system or its libraries are there:
		// no TPM (measured: Ubuntu 24.04 in a VM with no TPM prints
		// partial, -firmware, -driver, +system, +subsystem, -libraries).
		return TPMNone
	case drv == '-':
		return TPMUnusable // firmware only
	}
	// The driver is there. What systemd can't do with it comes first,
	// whatever the firmware says (chosen; not in the spec: the note names
	// these two for firmware and driver together, and a trial seal could
	// only fail here, which would let --no-tpm through on a computer with
	// a TPM).
	switch {
	case lib == '-':
		return TPMNoLibraries
	case sys == '-':
		return TPMNoSystem
	case fw == '-' && libMissing:
		return TPMLibrariesUnknown
	case fw == '-':
		return TPMTrial
	case fw == '+' && (found["subsystem"] == '-' || found["device"] == '-'):
		return TPMIncomplete
	case libMissing:
		// Every line found is a plus and the report is partial: the missing
		// line is the only thing left that can be the cause.
		return TPMLibrariesUnknown
	}
	return TPMUnreadable
}

// Texts of the TPM check. Those from AGENT-PLAN §11 are verbatim; the
// others are NEW.
const (
	// TextNoTPM stops install on a computer with no TPM 2.0 (AGENT-PLAN §11).
	TextNoTPM = "This computer has no TPM 2.0, so the connector's keys cannot be tied to its hardware. To install anyway, run `vettid-agent install --no-tpm`: the keys are then protected by this computer's host key, which an administrator can read."
	// TextNoTPMWithTPM refuses --no-tpm on a computer with a TPM 2.0
	// (AGENT-PLAN §11).
	TextNoTPMWithTPM = "This computer has a TPM 2.0, so --no-tpm is not allowed. Run `vettid-agent install` without it."
	// TextHostKeyNotice is install's notice after --no-tpm (AGENT-PLAN §11).
	TextHostKeyNotice = "Installed without a TPM 2.0: the connector's keys are protected by this computer's host key, which an administrator can read and which is not tied to this hardware."
	// TextHostKeyStatus is status's line for the host key (AGENT-PLAN §11).
	TextHostKeyStatus = "Keys: protected by this computer's host key, not a TPM 2.0 (installed with --no-tpm)."

	// NEW.
	TextNoLibraries = "This computer has a TPM 2.0 that systemd can't use yet, because the TPM 2.0 libraries are not installed. Install them (the tpm2-tss libraries, in packages named like libtss2) and run this again. --no-tpm is not allowed while this computer has a TPM 2.0."
	TextNoSystem    = "This computer has a TPM 2.0, but this systemd was built without support for it, so it can't use it. Use a systemd with TPM 2.0 support, and run this again. --no-tpm is not allowed while this computer has a TPM 2.0."
	TextUnusable    = "This computer has a TPM 2.0 that systemd can't use (it is reported by the firmware or the driver, but not both). Check the TPM in the firmware settings and that the kernel has its driver, and run this again. --no-tpm is not allowed while this computer has a TPM 2.0."
	TextIncomplete  = "This computer has a TPM 2.0, but systemd reports it as incomplete (its firmware, driver, system and libraries are found, and its subsystem or its device is not), so it can't use it. Check the TPM device and the kernel's TPM support, and run this again. --no-tpm is not allowed while this computer has a TPM 2.0."
	TextUnreadable  = "Could not tell whether this computer has a TPM 2.0: `systemd-creds has-tpm2` did not give an answer this program can read (an older systemd, or none). Nothing was changed."
	// TextLibrariesUnknown stops install, pair and forget on a systemd whose
	// report has no libraries line (252 and 253), when there are signs of a
	// TPM and the trial seal with it fails. It doesn't advise clearing the TPM.
	TextLibrariesUnknown = "This computer shows signs of a TPM 2.0, but a key could not be sealed with it. This systemd doesn't say whether the TPM 2.0 libraries are installed, and missing libraries are a possible cause: install them (the tpm2-tss libraries, in packages named like libtss2) and run this again. --no-tpm is not allowed while this computer has a TPM 2.0."
	// TextTPMGone stops pair and forget when the pairing was installed with
	// a TPM 2.0 and there is none that works now; the key is not sealed
	// to the host key instead.
	TextTPMGone = "This pairing was installed with a TPM 2.0, and this computer has none that works now, so the connector's key can't be sealed. Nothing was changed. To use this computer without one, uninstall the pairing and install it again with `--no-tpm`."
)

// TextSealFailed is what stops install, pair and forget when the TPM
// reports usable and the seal then fails: systemd's own error (chosen; not
// in the spec). --no-tpm stays refused, since a TPM is there.
func TextSealFailed(systemdError string) string {
	return fmt.Sprintf("This computer has a TPM 2.0, but systemd could not seal the connector's key with it: %s\nRepair or clear the TPM in the firmware settings, and run this again. --no-tpm is not allowed while this computer has a TPM 2.0.", systemdError)
}

// Mode is what a key is sealed to.
type Mode int

const (
	// ModeTPM is the host key and the TPM 2.0 (--with-key=host+tpm2).
	ModeTPM Mode = iota
	// ModeHost is the host key only (--with-key=host): readable by root and
	// not bound to hardware.
	ModeHost
)

// ErrTrialSealFailed is what a trial seal's func returns when systemd-creds
// ran and failed the seal: only that counts as the TPM not working. Any
// other error (a missing tool, a timeout, no random bytes) says nothing
// about the TPM, so the check stops with TextUnreadable (chosen; not in the
// spec).
var ErrTrialSealFailed = errors.New("the trial seal failed")

// Verdict is what the check decided: a mode, or a reason to stop.
type Verdict struct {
	Mode Mode
	// Stop is the text that stops the command, or "".
	Stop string
}

// NeedsTrial says whether the decision for k has to try a seal with the TPM
// (DecideInstall and DecidePair call their trial func only for these), so a
// caller can leave it until after the person agreed.
func NeedsTrial(k Kind) bool { return k == TPMTrial || k == TPMLibrariesUnknown }

// DecideInstall is install's decision. trial seals a throwaway key with
// the TPM; it is called only for TPMTrial, and its error says the TPM does
// not work.
func DecideInstall(k Kind, noTPM bool, trial func() error) Verdict {
	stop := func(t string) Verdict { return Verdict{Stop: t} }
	switch k {
	case TPMUsable:
		if noTPM {
			return stop(TextNoTPMWithTPM)
		}
		return Verdict{Mode: ModeTPM}
	case TPMNone:
		if noTPM {
			return Verdict{Mode: ModeHost}
		}
		return stop(TextNoTPM)
	case TPMTrial:
		switch err := trial(); {
		case err == nil:
			if noTPM {
				return stop(TextNoTPMWithTPM)
			}
			return Verdict{Mode: ModeTPM}
		case !errors.Is(err, ErrTrialSealFailed):
			return stop(TextUnreadable)
		}
		if noTPM {
			return Verdict{Mode: ModeHost}
		}
		return stop(TextNoTPM)
	case TPMLibrariesUnknown:
		// Never the host key and never --no-tpm: there are signs of a TPM.
		switch err := trial(); {
		case err == nil:
			if noTPM {
				return stop(TextNoTPMWithTPM)
			}
			return Verdict{Mode: ModeTPM}
		case !errors.Is(err, ErrTrialSealFailed):
			return stop(TextUnreadable)
		}
		return stop(TextLibrariesUnknown)
	case TPMNoLibraries:
		return stop(TextNoLibraries)
	case TPMNoSystem:
		return stop(TextNoSystem)
	case TPMUnusable:
		return stop(TextUnusable)
	case TPMIncomplete:
		return stop(TextIncomplete)
	}
	return stop(TextUnreadable)
}

// DecidePair is the decision of pair and forget, from the mode install
// recorded in the configuration (no_tpm). A pairing installed with
// --no-tpm is sealed to the host key without asking (chosen; not in the
// spec: the note says only that a TPM that is gone is refused). One
// installed with a TPM is sealed to it again, and refused when there is
// none that works.
func DecidePair(installedNoTPM bool, k Kind, trial func() error) Verdict {
	if installedNoTPM {
		return Verdict{Mode: ModeHost}
	}
	switch k {
	case TPMUsable:
		return Verdict{Mode: ModeTPM}
	case TPMTrial:
		switch err := trial(); {
		case err == nil:
			return Verdict{Mode: ModeTPM}
		case !errors.Is(err, ErrTrialSealFailed):
			return Verdict{Stop: TextUnreadable}
		}
		return Verdict{Stop: TextTPMGone}
	case TPMNone:
		return Verdict{Stop: TextTPMGone}
	case TPMLibrariesUnknown:
		switch err := trial(); {
		case err == nil:
			return Verdict{Mode: ModeTPM}
		case !errors.Is(err, ErrTrialSealFailed):
			return Verdict{Stop: TextUnreadable}
		}
		return Verdict{Stop: TextLibrariesUnknown}
	case TPMNoLibraries:
		return Verdict{Stop: TextNoLibraries}
	case TPMNoSystem:
		return Verdict{Stop: TextNoSystem}
	case TPMUnusable:
		return Verdict{Stop: TextUnusable}
	case TPMIncomplete:
		return Verdict{Stop: TextIncomplete}
	}
	return Verdict{Stop: TextUnreadable}
}
