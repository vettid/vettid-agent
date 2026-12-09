package runfolders

import "testing"

const (
	testService = "S-1-5-80-1-2-3-4-5"
	testLogon   = "S-1-5-5-0-77"
)

// The lists, pinned as literal SDDL: the spec's (AGENT-SEPARATE-ACCOUNT
// §3, "Files a run creates"), so a change to the code cannot change them
// unnoticed.
func TestLists(t *testing.T) {
	const base = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-80-1-2-3-4-5)"
	for _, c := range []struct{ name, got, want string }{
		{"BaseList", BaseList(testService), "D:P" + base},
		{"RunList", RunList(testService, testLogon),
			"D:P" + base + "(A;;0x1200af;;;S-1-5-5-0-77)(A;OICIIO;0x1301bf;;;S-1-5-5-0-77)(A;OICIIO;0x120000;;;OW)(A;OICIIO;WD;;;S-1-5-5-0-77)"},
		{"InList", InList(testService, testLogon), "D:P" + base + "(A;OICI;0x1200a9;;;S-1-5-5-0-77)"},
		{"SecretGranted", SecretGranted(testService, testLogon), "D:P" + base + "(A;OICI;FR;;;S-1-5-5-0-77)"},
		{"KeyList", KeyList(testService, testLogon), "D:P" + base + "(A;;0x100022;;;S-1-5-5-0-77)"},
	} {
		if c.got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, c.got, c.want)
		}
	}
}

func TestInherited(t *testing.T) {
	for _, c := range []struct {
		parent string
		dir    bool
		want   string
	}{
		{InList(testService, testLogon), false,
			"D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-80-1-2-3-4-5)(A;ID;0x1200a9;;;S-1-5-5-0-77)"},
		{InList(testService, testLogon), true,
			"D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;S-1-5-80-1-2-3-4-5)(A;OICIID;0x1200a9;;;S-1-5-5-0-77)"},
		// The folder-itself entry is not inherited; the inherit-only ones
		// are, without their inherit-only flag.
		{RunList(testService, testLogon), false,
			"D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-80-1-2-3-4-5)(A;ID;0x1301bf;;;S-1-5-5-0-77)(A;ID;0x120000;;;OW)(A;ID;WD;;;S-1-5-5-0-77)"},
		{KeyList(testService, testLogon), false, "D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-80-1-2-3-4-5)"},
	} {
		got, err := inherited(c.parent, c.dir)
		if err != nil || got != c.want {
			t.Errorf("inherited(%s, %v):\n got %s, %v\nwant %s", c.parent, c.dir, got, err, c.want)
		}
	}
	for _, bad := range []string{"D:(A;;FA;;;SY)", "D:P(D;;FA;;;SY)", "D:P(A;CI;FA;;;SY)", "D:P(A;;FA;;SY)", "D:P"} {
		if got, err := inherited(bad, false); err == nil {
			t.Errorf("inherited(%s) = %s, want an error", bad, got)
		}
	}
}
