package install

import (
	"os"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The goldens are written from AGENT-LINUX-RUNTIME §3 and §4, with HASH
// for the account hash of the pairing's name.
func golden(t *testing.T, file, n string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "HASH", channel.AccountHash(n))
}

func TestConnectorSocketUnitGolden(t *testing.T) {
	if got, want := ConnectorSocketText("work"), golden(t, "vettid-agent-work.socket", "work"); got != want {
		t.Errorf("socket unit:\n%s\nwant:\n%s", got, want)
	}
}

func TestConnectorServiceUnitGolden(t *testing.T) {
	if got, want := ConnectorServiceText("work"), golden(t, "vettid-agent-work.service", "work"); got != want {
		t.Errorf("service unit:\n%s\nwant:\n%s", got, want)
	}
}

// Another name changes every place the name or its hash appears, and
// nothing else.
func TestUnitsFollowTheName(t *testing.T) {
	for _, n := range []string{"a", "my-agent-2", strings.Repeat("z", 32)} {
		s := ConnectorServiceText(n)
		if want := strings.ReplaceAll(golden(t, "vettid-agent-work.service", n), "work", n); s != want {
			t.Errorf("%q: the unit differs from the golden with the name replaced", n)
		}
		if got := ConnectorSocketText(n); got != strings.ReplaceAll(golden(t, "vettid-agent-work.socket", n), "work", n) {
			t.Errorf("%q: the socket unit differs from the golden with the name replaced", n)
		}
	}
	if ConnectorServiceUnit("x") != "vettid-agent-x.service" || ConnectorSocketUnit("x") != "vettid-agent-x.socket" || RunHelperSocketUnit("x") != "vettid-runhelper-x.socket" {
		t.Error("unit names")
	}
}

// The hardening the service never loosens (§4): none of these is ever
// dropped from the text, whatever else changes.
func TestServiceUnitKeepsItsGuards(t *testing.T) {
	s := ConnectorServiceText("work")
	for _, l := range []string{"NoNewPrivileges=yes", "CapabilityBoundingSet=", "AmbientCapabilities=", "ProtectSystem=strict", "MemoryDenyWriteExecute=yes",
		"LimitCORE=1", "StateDirectoryMode=0700", "UMask=0077", "KeyringMode=private", "Restart=on-failure", "StartLimitBurst=3"} {
		if !strings.Contains(s, "\n"+l+"\n") {
			t.Errorf("the service unit has no %s", l)
		}
	}
}
