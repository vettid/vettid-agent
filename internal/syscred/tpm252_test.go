package syscred

import (
	"strings"
	"testing"
)

// The report of systemd 252 and 253 has no "libraries" line. The real
// output of 252 with no TPM (measured: Debian 12, a VM) is the first case;
// the others are built from it.
func TestClassifyHasTPM2NoLibrariesLine(t *testing.T) {
	const none252 = "partial\n-firmware\n-driver\n+system\n+subsystem\n"
	tests := []struct {
		name    string
		out     string
		exit    int
		systemd int
		want    Kind
	}{
		{"252, real: no TPM", none252, 3, 252, TPMNone},
		{"253, no TPM", none252, 3, 253, TPMNone},
		{"252, no TPM, word no", "no\n-firmware\n-driver\n-system\n-subsystem\n", 15, 252, TPMNone},
		{"252, yes", "yes\n+firmware\n+driver\n+system\n+subsystem\n", 0, 252, TPMLibrariesUnknown},
		{"253, yes", "yes\n+firmware\n+driver\n+system\n+subsystem\n", 0, 253, TPMLibrariesUnknown},
		{"252, yes with a device line", "yes\n+firmware\n+driver\n+system\n+subsystem\n+device /dev/tpmrm0\n", 0, 252, TPMLibrariesUnknown},
		{"252, yes, exit not 0", "yes\n+firmware\n+driver\n+system\n+subsystem\n", 1, 252, TPMUnreadable},
		{"252, +firmware +driver, partial", "partial\n+firmware\n+driver\n+system\n+subsystem\n", 1, 252, TPMLibrariesUnknown},
		{"252, +firmware +driver, partial, exit 0", "partial\n+firmware\n+driver\n+system\n+subsystem\n", 0, 252, TPMUnreadable},
		{"252, +driver only", "partial\n-firmware\n+driver\n+system\n+subsystem\n", 1, 252, TPMLibrariesUnknown},
		{"252, +firmware only stays unusable", "partial\n+firmware\n-driver\n+system\n+subsystem\n", 2, 252, TPMUnusable},
		{"252, system missing with a TPM", "partial\n+firmware\n+driver\n-system\n+subsystem\n", 4, 252, TPMNoSystem},
		{"252, subsystem missing with a TPM", "partial\n+firmware\n+driver\n+system\n-subsystem\n", 16, 252, TPMIncomplete},
		{"252, a minus libraries line still counts", "partial\n+firmware\n+driver\n+system\n+subsystem\n-libraries\n", 8, 252, TPMNoLibraries},
		{"252, the libraries line present", "yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n", 0, 252, TPMUsable},
		// A newer systemd has the line; a report without it is cut short.
		{"254, no libraries line, no TPM", none252, 3, 254, TPMUnreadable},
		{"255, cut short, yes", "yes\n+firmware\n+driver\n+system\n+subsystem\n", 0, 255, TPMUnreadable},
		{"251, no libraries line", none252, 3, 251, TPMUnreadable},
		{"unknown systemd, no libraries line", none252, 3, 0, TPMUnreadable},
		{"259, cut short at the libraries", "partial\n-firmware\n-driver\n+system\n+subsystem\n", 3, 259, TPMUnreadable},
		// The other four lines stay required on 252.
		{"252, no subsystem line", "partial\n-firmware\n-driver\n+system\n", 3, 252, TPMUnreadable},
		{"252, no system line", "partial\n-firmware\n-driver\n+subsystem\n", 3, 252, TPMUnreadable},
		{"252, no driver line", "partial\n-firmware\n+system\n+subsystem\n", 3, 252, TPMUnreadable},
		{"252, no firmware line", "partial\n-driver\n+system\n+subsystem\n", 3, 252, TPMUnreadable},
		{"252, no TPM, exit 0", none252, 0, 252, TPMUnreadable},
		{"252, no lines at all", "yes\n", 0, 252, TPMUnreadable},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			if got := ClassifyHasTPM2Systemd(c.out, c.exit, c.systemd); got != c.want {
				t.Errorf("%v, want %v", got, c.want)
			}
		})
	}
	// The old entry point reads no report without the line.
	if got := ClassifyHasTPM2(none252, 3); got != TPMUnreadable {
		t.Errorf("ClassifyHasTPM2: %v", got)
	}
}

func TestNeedsTrial(t *testing.T) {
	for k := TPMUsable; k <= TPMLibrariesUnknown; k++ {
		want := k == TPMTrial || k == TPMLibrariesUnknown
		if NeedsTrial(k) != want {
			t.Errorf("%v: %v", k, NeedsTrial(k))
		}
	}
}

func TestLibrariesUnknownText(t *testing.T) {
	want := "This computer shows signs of a TPM 2.0, but a key could not be sealed with it. This systemd doesn't say whether the TPM 2.0 libraries are installed, and missing libraries are a possible cause: install them (the tpm2-tss libraries, in packages named like libtss2) and run this again. --no-tpm is not allowed while this computer has a TPM 2.0."
	if TextLibrariesUnknown != want || strings.Contains(TextLibrariesUnknown, "clear") {
		t.Errorf("%q", TextLibrariesUnknown)
	}
}

func TestParseSystemdVersion(t *testing.T) {
	tests := []struct {
		out  string
		want int
		ok   bool
	}{
		{"systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT\n", 255, true},
		{"systemd 252 (252.39-1~deb12u1)\n+PAM\n", 252, true},
		{"systemd 256 (256.7-1.fc40)\n", 256, true},
		{"systemd 257.3-1-arch (257.3-1-arch)\n", 257, true},
		{"systemd 254.5\n", 254, true},
		{"systemd 252", 252, true},
		{"systemd 252 anything at all here", 252, true},
		{"systemd 252\r\n", 252, true},
		{"systemd 252~rc1 (252~rc1-1)\n", 0, false},
		{"systemd 252-rc1 (252-rc1)\n", 0, false},
		{"systemd 252rc1\n", 0, false},
		{"systemd 252abc\n", 0, false},
		{"systemd 252.\n", 0, false},
		{"systemd 252 (x)\nsystemd 1\n", 252, true},
		{"systemd\n", 0, false},
		{"systemd abc\n", 0, false},
		{"systemd 25 2\n", 25, true},
		{"foo 255 (255)\n", 0, false},
		{"hello\n", 0, false},
		{" systemd 255\n", 0, false},
		{"\nsystemd 255\n", 0, false},
		{"", 0, false},
	}
	for _, c := range tests {
		n, ok := ParseSystemdVersion(c.out)
		if n != c.want || ok != c.ok {
			t.Errorf("%q: %d %v, want %d %v", c.out, n, ok, c.want, c.ok)
		}
	}
}
