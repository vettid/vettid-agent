//go:build windows

package install

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
)

// fakes replaces the registry read and the group check for one test.
func fakes(t *testing.T, lua func() (uint64, error), admin func(string) (bool, error)) {
	t.Helper()
	oldLUA, oldAdmin := readEnableLUA, isAdministrator
	readEnableLUA, isAdministrator = lua, admin
	t.Cleanup(func() { readEnableLUA, isAdministrator = oldLUA, oldAdmin })
}

func luaIs(v uint64) func() (uint64, error) { return func() (uint64, error) { return v, nil } }

func adminIs(v bool) func(string) (bool, error) { return func(string) (bool, error) { return v, nil } }

// A standard member passes; every refusal is its own error, in the order
// UAC, the built-in Administrator, then the groups; a check that can't be
// made refuses.
func TestCheckMember(t *testing.T) {
	std := Member{Name: `PC\agent`, SID: "S-1-5-21-1-2-3-1001"}
	rid500 := Member{Name: `PC\Admin`, SID: "S-1-5-21-1-2-3-500"}

	fakes(t, luaIs(1), adminIs(false))
	if err := CheckMember(std); err != nil {
		t.Errorf("a standard member: %v", err)
	}

	// UAC off refuses first, even for a standard member.
	fakes(t, luaIs(0), func(string) (bool, error) { t.Error("groups read with UAC off"); return false, nil })
	if err := CheckMember(std); !errors.Is(err, ErrUACOff) {
		t.Errorf("UAC off: %v", err)
	}
	// A missing or unreadable EnableLUA is not taken as on.
	fakes(t, func() (uint64, error) { return 0, windows.ERROR_FILE_NOT_FOUND }, adminIs(false))
	if err := CheckMember(std); !errors.Is(err, ErrNotChecked) || !strings.Contains(err.Error(), "EnableLUA") {
		t.Errorf("EnableLUA unreadable: %v", err)
	}

	// RID 500 refuses without its groups being asked.
	fakes(t, luaIs(1), func(string) (bool, error) { t.Error("groups read for RID 500"); return false, nil })
	if err := CheckMember(rid500); !errors.Is(err, ErrAdministrator) {
		t.Errorf("the built-in Administrator: %v", err)
	}

	fakes(t, luaIs(1), adminIs(true))
	if err := CheckMember(std); !errors.Is(err, ErrAdministrator) {
		t.Errorf("a member of Administrators: %v", err)
	}
	fakes(t, luaIs(1), func(string) (bool, error) { return false, errors.New("NetUserGetLocalGroups: 2221") })
	if err := CheckMember(std); !errors.Is(err, ErrNotChecked) || errors.Is(err, ErrAdministrator) {
		t.Errorf("groups unreadable: %v", err)
	}
	fakes(t, luaIs(1), adminIs(false))
	if err := CheckMember(Member{Name: `PC\x`, SID: "not a SID"}); !errors.Is(err, ErrNotChecked) {
		t.Errorf("a bad SID: %v", err)
	}
}

// RID 500 of an account domain only: not another RID, not a SID of
// another shape.
func TestBuiltinAdministrator(t *testing.T) {
	for s, want := range map[string]bool{
		"S-1-5-21-1-2-3-500":       true,
		"S-1-5-21-111-222-333-500": true,
		"S-1-5-21-1-2-3-501":       false,
		"S-1-5-21-1-2-3-1001":      false,
		"S-1-5-21-1-2-500":         false, // too few sub-authorities
		"S-1-5-21-1-2-3-4-500":     false, // too many
		"S-1-5-32-544":             false,
		"S-1-5-22-1-2-3-500":       false, // not an account domain
		"S-1-12-1-1-2-3-500":       false, // another authority's shape
	} {
		sid, err := windows.StringToSid(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := builtinAdministrator(sid); got != want {
			t.Errorf("%s: %v, want %v", s, got, want)
		}
	}
}

// The account running the test resolves to itself; a group, a well-known
// account and a name with no account are refused as not users.
func TestResolveMember(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	acct, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	for _, given := range []string{acct, domain + `\` + acct} {
		m, err := ResolveMember(given)
		if err != nil || m.SID != u.User.Sid.String() || !strings.EqualFold(m.Name, domain+`\`+acct) {
			t.Errorf("%q: %+v, %v", given, m, err)
		}
	}
	for _, bad := range []string{"", "Administrators", "SYSTEM", "Everyone", "vettid-no-such-account-7f3a"} {
		if m, err := ResolveMember(bad); !errors.Is(err, ErrNotUser) {
			t.Errorf("%q: %+v, %v; want ErrNotUser", bad, m, err)
		}
	}
}

// The real reads work on this computer, and the member check agrees with
// runner.IsAdministrator for the account running the test.
func TestCheckMemberReal(t *testing.T) {
	v, err := readEnableLUA()
	if err != nil {
		t.Fatalf("reading EnableLUA: %v", err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	acct, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ResolveMember(domain + `\` + acct)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := runner.IsAdministrator(m.Name)
	if err != nil {
		t.Fatal(err)
	}
	err = CheckMember(m)
	switch {
	case v == 0:
		if !errors.Is(err, ErrUACOff) {
			t.Errorf("UAC is off here, but: %v", err)
		}
	case admin || builtinAdministrator(u.User.Sid):
		if !errors.Is(err, ErrAdministrator) {
			t.Errorf("%s is an administrator, but: %v", m.Name, err)
		}
	default:
		if err != nil {
			t.Errorf("%s is a standard user, but: %v", m.Name, err)
		}
	}
	t.Logf("EnableLUA %d, %s administrator %v: %v", v, m.Name, admin, err)
}
