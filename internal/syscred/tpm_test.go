package syscred

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestClassifyHasTPM2(t *testing.T) {
	const (
		yes = "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n+device /dev/tpmrm0 (/sys/devices/pnp0/00:06/tpmrm/tpmrm0)\n"
	)
	tests := []struct {
		name string
		out  string
		exit int
		want Kind
	}{
		{"yes", yes, 0, TPMUsable},
		{"yes with a crlf", strings.ReplaceAll(yes, "\n", "\r\n"), 0, TPMUsable},
		{"yes, exit not 0", yes, 1, TPMUnreadable},
		{"yes but a minus line", "yes\n+firmware\n-driver\n", 0, TPMUnreadable},
		{"no", "no\n-firmware\n-driver\n-system\n-subsystem\n+libraries\n", 15, TPMNone},
		{"no, bare is cut short", "no\n-firmware\n-driver\n", 3, TPMUnreadable},
		{"unknown first line, complete -firmware -driver", "maybe\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n", 3, TPMUnreadable},
		{"no, complete, exit 0", "no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n", 0, TPMUnreadable},
		{"no, complete", "no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n", 15, TPMNone},
		{"no, with a device line after it", "no\n-firmware\n-driver\n-system\n-subsystem\n-libraries\n+device /dev/tpm0\n", 15, TPMUnreadable},
		{"partial, no firmware and no driver, with a device", "partial\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n+device /dev/tpm0\n", 3, TPMUnreadable},
		{"no but exit 0", "no\n-firmware\n-driver\n", 0, TPMUnreadable},
		{"no with a driver", "no\n-firmware\n+driver\n", 1, TPMUnreadable},
		{"no with no lines", "no\n", 1, TPMUnreadable},
		{"libraries missing", "partial\n+firmware\n+driver\n+system\n+subsystem\n-libraries\n", 8, TPMNoLibraries},
		{"system missing", "partial\n+firmware\n+driver\n-system\n+subsystem\n+libraries\n", 4, TPMNoSystem},
		{"both missing: libraries first", "partial\n+firmware\n+driver\n-system\n+subsystem\n-libraries\n", 12, TPMNoLibraries},
		{"driver, no firmware", "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n", 1, TPMTrial},
		{"driver, no firmware, no libraries", "partial\n-firmware\n+driver\n+system\n+subsystem\n-libraries\n", 9, TPMNoLibraries},
		{"driver, no firmware, no system", "partial\n-firmware\n+driver\n-system\n+subsystem\n+libraries\n", 5, TPMNoSystem},
		{"firmware, no driver", "partial\n+firmware\n-driver\n+system\n+subsystem\n+libraries\n", 2, TPMUnusable},
		{"all found but the device", "partial\n+firmware\n+driver\n+system\n-subsystem\n+libraries\n", 16, TPMIncomplete},
		{"all found but the device", "partial\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n-device\n", 32, TPMIncomplete},
		{"all found, nothing missing, yet partial", "partial\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n+device\n", 1, TPMUnreadable},
		{"measured: Ubuntu 26.04, systemd 259, a VM with no TPM, with the libraries' names", "partial\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n  +libtss2-esys.so.0\n  +libtss2-rc.so.0\n  +libtss2-mu.so.0\n", 3, TPMNone},
		{"measured: Ubuntu 24.04, systemd 255, the kernel's vtpm proxy with swtpm", "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n", 1, TPMTrial},
		{"partial, no firmware and no driver, cut short", "partial\n-firmware\n-driver\n", 3, TPMUnreadable},
		{"measured: Ubuntu 24.04, systemd 255, a VM with no TPM", "partial\n-firmware\n-driver\n+system\n+subsystem\n-libraries\n", 19, TPMNone},
		{"partial, complete, exit 0", "partial\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n", 0, TPMUnreadable},
		{"partial, complete, exit 0, trial shape", "partial\n-firmware\n+driver\n+system\n+subsystem\n+libraries\n", 0, TPMUnreadable},
		{"partial, exit 0", "partial\n+firmware\n+driver\n-libraries\n+system\n", 0, TPMUnreadable},
		{"partial, libraries line missing", "partial\n+firmware\n+driver\n+system\n", 1, TPMUnreadable},
		{"partial, driver line missing", "partial\n+firmware\n+system\n+libraries\n", 1, TPMUnreadable},
		{"yes with no lines (cut short)", "yes\n", 0, TPMUnreadable},
		{"yes without the libraries line", "yes\n+firmware\n+driver\n+system\n+subsystem\n", 0, TPMUnreadable},
		{"yes without the driver line", "yes\n+firmware\n+system\n+libraries\n", 0, TPMUnreadable},
		{"yes without the subsystem line", "yes\n+firmware\n+driver\n+system\n+libraries\n", 0, TPMUnreadable},
		{"both + and - for one name", "yes\n+firmware\n-firmware\n+driver\n+system\n+libraries\n", 0, TPMUnreadable},
		{"the same line twice", "partial\n+firmware\n+firmware\n-driver\n+system\n+libraries\n", 2, TPMUnreadable},
		{"no, but firmware found", "no\n+firmware\n-driver\n-system\n-subsystem\n-libraries\n", 15, TPMUnreadable},
		{"no, with no lines", "no\n", 3, TPMUnreadable},
		{"no, driver line missing", "no\n-firmware\n", 3, TPMUnreadable},
		{"empty", "", 1, TPMUnreadable},
		{"only blank lines", "\n\n", 1, TPMUnreadable},
		{"unknown first line", "maybe\n+firmware\n+driver\n", 1, TPMUnreadable},
		{"first line in capitals", "YES\n", 0, TPMUnreadable},
		{"the first line has more", "yes please\n", 0, TPMUnreadable},
		{"a line without a sign", "partial\nfirmware\n+driver\n", 1, TPMUnreadable},
		{"a bare sign", "partial\n+\n+driver\n", 1, TPMUnreadable},
		{"a repeated name", "partial\n-firmware\n+firmware\n+driver\n", 1, TPMUnreadable},
		{"a message instead", "Failed to determine whether a TPM2 is present.\n", 1, TPMUnreadable},
		{"a blank line in the middle", "partial\n+firmware\n\n+driver\n+system\n+libraries\n", 1, TPMUnreadable},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			if got := ClassifyHasTPM2(c.out, c.exit); got != c.want {
				t.Errorf("%v, want %v", got, c.want)
			}
		})
	}
}

func fail() error { return fmt.Errorf("%w: nope", ErrTrialSealFailed) }

// cantTell is an error that says nothing about the TPM (a missing tool, a
// timeout).
func cantTell() error { return errors.New("systemd-creds could not be run") }
func ok() error       { return nil }

func TestDecideInstall(t *testing.T) {
	tests := []struct {
		name  string
		k     Kind
		noTPM bool
		trial func() error
		mode  Mode
		stop  string // "" means none
	}{
		{"usable", TPMUsable, false, nil, ModeTPM, ""},
		{"usable, --no-tpm refused", TPMUsable, true, nil, 0, TextNoTPMWithTPM},
		{"none stops", TPMNone, false, nil, 0, TextNoTPM},
		{"none, --no-tpm", TPMNone, true, nil, ModeHost, ""},
		{"trial ok", TPMTrial, false, ok, ModeTPM, ""},
		{"trial ok, --no-tpm refused", TPMTrial, true, ok, 0, TextNoTPMWithTPM},
		{"trial fails stops", TPMTrial, false, fail, 0, TextNoTPM},
		{"trial fails, --no-tpm", TPMTrial, true, fail, ModeHost, ""},
		{"trial can't tell stops", TPMTrial, false, cantTell, 0, TextUnreadable},
		{"libraries unknown, seal works", TPMLibrariesUnknown, false, ok, ModeTPM, ""},
		{"libraries unknown, seal works, --no-tpm refused", TPMLibrariesUnknown, true, ok, 0, TextNoTPMWithTPM},
		{"libraries unknown, seal fails: stops, not the host key", TPMLibrariesUnknown, false, fail, 0, TextLibrariesUnknown},
		{"libraries unknown, seal fails, --no-tpm: still stops", TPMLibrariesUnknown, true, fail, 0, TextLibrariesUnknown},
		{"libraries unknown, seal can't tell", TPMLibrariesUnknown, true, cantTell, 0, TextUnreadable},
		{"trial can't tell, --no-tpm still stops", TPMTrial, true, cantTell, 0, TextUnreadable},
		{"libraries", TPMNoLibraries, false, nil, 0, TextNoLibraries},
		{"libraries, --no-tpm refused", TPMNoLibraries, true, nil, 0, TextNoLibraries},
		{"system", TPMNoSystem, false, nil, 0, TextNoSystem},
		{"system, --no-tpm refused", TPMNoSystem, true, nil, 0, TextNoSystem},
		{"unusable, --no-tpm refused", TPMUnusable, true, nil, 0, TextUnusable},
		{"incomplete, --no-tpm refused", TPMIncomplete, true, nil, 0, TextIncomplete},
		{"incomplete", TPMIncomplete, false, nil, 0, TextIncomplete},
		{"unreadable stops", TPMUnreadable, false, nil, 0, TextUnreadable},
		{"unreadable, --no-tpm still stops", TPMUnreadable, true, nil, 0, TextUnreadable},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			v := DecideInstall(c.k, c.noTPM, c.trial)
			if v.Stop != c.stop || (c.stop == "" && v.Mode != c.mode) {
				t.Errorf("%+v, want mode %v stop %q", v, c.mode, c.stop)
			}
		})
	}
	// The trial runs only for TPMTrial and TPMLibrariesUnknown (NeedsTrial).
	for _, k := range []Kind{TPMUsable, TPMNone, TPMNoLibraries, TPMNoSystem, TPMUnusable, TPMIncomplete, TPMUnreadable} {
		DecideInstall(k, false, func() error { t.Errorf("trial for %v", k); return nil })
	}
}

func TestDecidePair(t *testing.T) {
	tests := []struct {
		name        string
		noTPM       bool
		k           Kind
		trial       func() error
		mode        Mode
		stop        string
		mustNotCall bool
	}{
		{"installed with a TPM, usable", false, TPMUsable, nil, ModeTPM, "", false},
		{"installed with a TPM, gone", false, TPMNone, nil, 0, TextTPMGone, false},
		{"installed with a TPM, trial ok", false, TPMTrial, ok, ModeTPM, "", false},
		{"installed with a TPM, trial fails", false, TPMTrial, fail, 0, TextTPMGone, false},
		{"installed with a TPM, libraries unknown, seal works", false, TPMLibrariesUnknown, ok, ModeTPM, "", false},
		{"installed with a TPM, libraries unknown, seal fails", false, TPMLibrariesUnknown, fail, 0, TextLibrariesUnknown, false},
		{"installed with a TPM, libraries unknown, can't tell", false, TPMLibrariesUnknown, cantTell, 0, TextUnreadable, false},
		{"installed with a TPM, trial can't tell", false, TPMTrial, cantTell, 0, TextUnreadable, false},
		{"installed with a TPM, libraries gone", false, TPMNoLibraries, nil, 0, TextNoLibraries, false},
		{"installed with a TPM, unreadable", false, TPMUnreadable, nil, 0, TextUnreadable, false},
		{"installed with a TPM, incomplete", false, TPMIncomplete, nil, 0, TextIncomplete, false},
		{"installed with --no-tpm, none", true, TPMNone, nil, ModeHost, "", true},
		{"installed with --no-tpm, a TPM appeared", true, TPMUsable, nil, ModeHost, "", true},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			v := DecidePair(c.noTPM, c.k, c.trial)
			if v.Stop != c.stop || (c.stop == "" && v.Mode != c.mode) {
				t.Errorf("%+v, want mode %v stop %q", v, c.mode, c.stop)
			}
		})
	}
}

// Output over the cap is not read, however it begins.
func TestClassifyHasTPM2Cap(t *testing.T) {
	long := "partial\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n" + strings.Repeat("  +x\n", 2000)
	if got := ClassifyHasTPM2(long, 3); got != TPMUnreadable {
		t.Errorf("%v", got)
	}
	if got := ClassifyHasTPM2(long[:200], 3); got == TPMUnreadable {
		t.Log("a short one is read:", got)
	}
}

// A report cut short at any line is not read, whatever its first line says:
// each full report, with each of its lines taken out in turn.
func TestClassifyHasTPM2CutShortAtEachLine(t *testing.T) {
	reports := map[string]struct {
		lines []string
		exit  int
		want  Kind
	}{
		"yes":                {[]string{"yes", "+firmware", "+driver", "+system", "+subsystem", "+libraries"}, 0, TPMUsable},
		"no":                 {[]string{"no", "-firmware", "-driver", "-system", "-subsystem", "-libraries"}, 15, TPMNone},
		"partial, none":      {[]string{"partial", "-firmware", "-driver", "+system", "+subsystem", "+libraries"}, 3, TPMNone},
		"partial, trial":     {[]string{"partial", "-firmware", "+driver", "+system", "+subsystem", "+libraries"}, 1, TPMTrial},
		"partial, libraries": {[]string{"partial", "+firmware", "+driver", "+system", "+subsystem", "-libraries"}, 8, TPMNoLibraries},
		"partial, firmware":  {[]string{"partial", "+firmware", "-driver", "+system", "+subsystem", "+libraries"}, 2, TPMUnusable},
	}
	for name, r := range reports {
		if got := ClassifyHasTPM2(strings.Join(r.lines, "\n")+"\n", r.exit); got != r.want {
			t.Errorf("%s: the full report is %v, want %v", name, got, r.want)
		}
		for i := 1; i < len(r.lines); i++ {
			cut := append(append([]string{}, r.lines[:i]...), r.lines[i+1:]...)
			if got := ClassifyHasTPM2(strings.Join(cut, "\n")+"\n", r.exit); got != TPMUnreadable {
				t.Errorf("%s without %q: %v", name, r.lines[i], got)
			}
		}
	}
}
