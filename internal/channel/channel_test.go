package channel

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// TrustedInstaller's SID is fixed and published; it checks the
// derivation of a virtual service account's SID from its name.
func TestServiceSIDTrustedInstaller(t *testing.T) {
	const want = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	for _, name := range []string{"TrustedInstaller", "trustedinstaller", "TRUSTEDINSTALLER"} {
		if got := ServiceSID(name); got != want {
			t.Errorf("ServiceSID(%q) = %s, want %s", name, got, want)
		}
	}
}

func TestAdmit(t *testing.T) {
	member := Identity{Member: true}
	admin := Identity{ElevatedAdmin: true, HoldsAdmins: true}
	both := Identity{Member: true, ElevatedAdmin: true, HoldsAdmins: true} // the member, elevated
	memberAdmin := Identity{Member: true, HoldsAdmins: true}               // the member, an administrator not elevated
	nobody := Identity{}
	cases := []struct {
		op   Op
		id   Identity
		want bool
	}{
		{OpMCP, member, true},
		{OpMCP, admin, false},       // an administrator who is not the member: no tools
		{OpMCP, both, false},        // a member who is an administrator: no tools
		{OpMCP, memberAdmin, false}, // also with Administrators deny-only
		{OpStatus, memberAdmin, true},
		{OpPair, memberAdmin, false},
		{OpForget, both, true}, // a member who is an administrator may still forget, elevated
		{OpForget, memberAdmin, false},
		{OpMCP, nobody, false},
		{OpFile, member, FileOpOn}, // a file goes as tools do: the member only, once on
		{OpFile, admin, false},
		{OpFile, both, false},
		{OpFile, memberAdmin, false},
		{OpFile, nobody, false},
		{OpStatus, member, true},
		{OpStatus, admin, true},
		{OpStatus, nobody, false},
		{OpPair, member, false}, // the member's normal process: never pair
		{OpPair, admin, true},
		{OpPair, both, false},
		{OpForget, member, false},
		{OpForget, admin, true},
		{OpForget, nobody, false},
		{OpLive, member, false}, // the member's normal process: never the live query
		{OpLive, memberAdmin, false},
		{OpLive, admin, true},
		{OpLive, both, true},
		{OpLive, nobody, false},
		{OpRunners, member, false}, // the runner passwords: an elevated administrator only
		{OpRunners, memberAdmin, false},
		{OpRunners, admin, true},
		{OpRunners, both, true},
		{OpRunners, nobody, false},
		{OpShare, member, false}, // the member's normal process: never share
		{OpShare, memberAdmin, false},
		{OpShare, admin, true},
		{OpShare, both, false}, // a member who is an administrator: refused, as for pair
		{OpShare, nobody, false},
		{Op("unknown"), both, false},
		{Op(""), both, false},
	}
	for _, c := range cases {
		err := Admit(c.op, c.id)
		if (err == nil) != c.want {
			t.Errorf("Admit(%q, %+v) = %v, want allowed %v", c.op, c.id, err, c.want)
		}
		wantErr := ErrNotAllowed
		if (c.op == OpMCP || (c.op == OpFile && FileOpOn) || c.op == OpPair || c.op == OpShare) && c.id.Member && c.id.HoldsAdmins {
			wantErr = ErrMemberIsAdmin
		}
		if err != nil && !errors.Is(err, wantErr) {
			t.Errorf("Admit(%q, %+v) = %v, want %v", c.op, c.id, err, wantErr)
		}
	}
}

// With User Account Control off, or the built-in Administrator as the
// member, an elevated client's pair and forget are refused
// (ErrElevationUnproven): elevation proves nothing then. status, the live
// query and the runner passwords are unchanged, and so are refusals.
func TestAdmitElevationUnproven(t *testing.T) {
	for _, weak := range []Identity{{UACOff: true}, {MemberBuiltinAdmin: true}, {UACOff: true, MemberBuiltinAdmin: true}} {
		admin, both, member := weak, weak, weak
		admin.ElevatedAdmin, admin.HoldsAdmins = true, true
		both.Member, both.ElevatedAdmin, both.HoldsAdmins = true, true, true
		member.Member = true
		for _, id := range []Identity{admin, both} {
			for _, op := range []Op{OpPair, OpForget, OpShare} {
				if err := Admit(op, id); !errors.Is(err, ErrElevationUnproven) {
					t.Errorf("Admit(%q, %+v) = %v, want ErrElevationUnproven", op, id, err)
				}
			}
			for _, op := range []Op{OpStatus, OpLive, OpRunners} {
				if err := Admit(op, id); err != nil {
					t.Errorf("Admit(%q, %+v) = %v, want allowed", op, id, err)
				}
			}
		}
		for _, op := range []Op{OpPair, OpForget, OpShare} {
			if err := Admit(op, member); !errors.Is(err, ErrNotAllowed) {
				t.Errorf("Admit(%q, %+v) = %v, want ErrNotAllowed", op, member, err)
			}
		}
		if err := Admit(OpMCP, member); err != nil {
			t.Errorf("tools for a standard member, %+v: %v", member, err)
		}
	}
}

// The account names of A3.10a (8): the first 8 hexadecimal digits of the
// SHA-256 of the pairing's name (printf work | sha256sum).
func TestAccountNames(t *testing.T) {
	if got := AccountHash("work"); got != "00e13ed7" {
		t.Errorf("AccountHash(work) = %s", got)
	}
	if got := AccountHash("a"); got != "ca978112" {
		t.Errorf("AccountHash(a) = %s", got)
	}
	for got, want := range map[string]string{
		ConnectorUser("work"): "vettid-c-00e13ed7",
		RunnerUser("work", 1): "vettid-r-00e13ed7-1",
		RunnerUser("work", 2): "vettid-r-00e13ed7-2",
		MemberGroup("work"):   "vettid-m-00e13ed7",
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}

func TestNames(t *testing.T) {
	for _, n := range []string{"a", "work", "claude-1", "0", strings.Repeat("a", 32),
		"co", "conn", "con1", "nul-1", "com", "com10", "lpt", "lpta", "auxx", "prn0"} {
		if !ValidName(n) {
			t.Errorf("ValidName(%q) = false", n)
		}
	}
	// Windows device names are refused on every platform.
	for _, n := range []string{"con", "prn", "aux", "nul", "com0", "com1", "com9", "lpt0", "lpt5", "lpt9"} {
		if ValidName(n) {
			t.Errorf("ValidName(%q) = true, want the device name refused", n)
		}
	}
	for _, n := range []string{"", "-a", "A", "a_b", "a.b", "a b", `a\b`, "a/b", strings.Repeat("a", 33), "é"} {
		if ValidName(n) {
			t.Errorf("ValidName(%q) = true", n)
		}
	}
	r := strings.Repeat("0a", 16)
	if !validPipe("work", "vettid-agent-work-"+r) {
		t.Error("a valid pipe name refused")
	}
	for _, p := range []string{"vettid-agent-other-" + r, "vettid-agent-work-" + r + "0", "vettid-agent-work-" + strings.ToUpper(r), "x" + "vettid-agent-work-" + r} {
		if validPipe("work", p) {
			t.Errorf("validPipe(work, %q) = true", p)
		}
	}
}

// hello runs a client's and a server's hello over an in-memory pipe.
func hello(t *testing.T, op Op, clientV, serverV string) (clientErr, serverErr error, gotOp Op) {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	type res struct {
		op  Op
		err error
	}
	done := make(chan res, 1)
	go func() {
		op, err := readClientHello(s, serverV)
		if err == nil {
			err = accept(s, serverV)
		}
		done <- res{op, err}
	}()
	clientErr = clientHandshake(c, op, clientV)
	r := <-done
	return clientErr, r.err, r.op
}

func TestHello(t *testing.T) {
	if cerr, serr, op := hello(t, OpMCP, "v1.2.3", "v1.2.3"); cerr != nil || serr != nil || op != OpMCP {
		t.Fatalf("same versions: client %v, server %v, op %q", cerr, serr, op)
	}
	// Each end refuses the other's version.
	cerr, serr, _ := hello(t, OpMCP, "v1.2.3", "v1.2.4")
	if !errors.Is(cerr, ErrVersionsDiffer) || !errors.Is(serr, ErrVersionsDiffer) {
		t.Fatalf("versions differ: client %v, server %v", cerr, serr)
	}
	// An unknown operation is refused by the server.
	cerr, serr, _ = hello(t, Op("unknown"), "v1", "v1")
	if !errors.Is(cerr, ErrBadHello) || !errors.Is(serr, ErrBadHello) {
		t.Fatalf("unknown op: client %v, server %v", cerr, serr)
	}
}

// The client also refuses a server that accepts a hello of another
// version: the check is made at both ends.
func TestHelloClientChecksServerVersion(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		_, _ = readLine(s)
		_ = accept(s, "v9")
	}()
	if err := clientHandshake(c, OpMCP, "v1"); !errors.Is(err, ErrVersionsDiffer) {
		t.Fatalf("client accepted a server of another version: %v", err)
	}
}

func TestServerHelloRefusals(t *testing.T) {
	for _, in := range []string{
		"not json\n",
		`{"vettid_channel":2,"op":"mcp","version":"v1"}` + "\n",
		`{"vettid_channel":1,"op":"mcp","version":"v1","path":"C:\\x"}` + "\n", // nothing else is taken
		strings.Repeat("x", maxHello+10) + "\n",
		"",
	} {
		c, s := net.Pipe()
		go func() {
			_, _ = io.WriteString(c, in)
			c.Close()
		}()
		_ = s.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := readClientHello(s, "v1"); err == nil {
			t.Errorf("hello %.40q accepted", in)
		}
		c.Close()
		s.Close()
	}
}

// The hello reads nothing past its line: the operation's bytes after it
// are left for the operation.
func TestHelloLeavesTheRest(t *testing.T) {
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		_, _ = io.WriteString(c, `{"vettid_channel":1,"op":"mcp","version":"v1"}`+"\n"+`{"jsonrpc":"2.0"}`+"\n")
	}()
	if _, err := readClientHello(s, "v1"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(s).ReadString('\n')
	if err != nil || line != `{"jsonrpc":"2.0"}`+"\n" {
		t.Fatalf("after the hello: %q, %v", line, err)
	}
}

// A build without the runtest tag knows no test operation: "testrun" is
// not an operation, and an elevated administrator is refused it.
func TestNoTestOpsInRelease(t *testing.T) {
	op := Op("testrun")
	if testOps[op] && !runtestBuild {
		t.Fatal("a build without the runtest tag knows testrun")
	}
	if runtestBuild {
		t.Skip("a runtest build")
	}
	if op.valid() {
		t.Error("testrun is an operation")
	}
	if err := Admit(op, Identity{ElevatedAdmin: true, HoldsAdmins: true}); err == nil {
		t.Error("an elevated administrator was admitted to testrun")
	}
}

func TestRefusalClass(t *testing.T) {
	for err, want := range map[error]string{
		ErrElevationUnproven:                         "elevation_unproven",
		fmt.Errorf("pair: %w", ErrElevationUnproven): "elevation_unproven",
		ErrMemberIsAdmin:                             "member_is_admin",
		ErrNotAllowed:                                "not_allowed",
		ErrBusy:                                      "busy",
		ErrVersionsDiffer:                            "versions_differ",
		ErrBadHello:                                  "bad_hello",
		errors.New(`\\.\pipe\secret S-1-5-21-1-2-3-1001`): "other",
	} {
		if got := RefusalClass(err); got != want {
			t.Errorf("RefusalClass(%v) = %q, want %q", err, got, want)
		}
	}
}

// TestFileOpOff: while FileOpOn is false the file operation is no
// operation: a hello naming it is not valid, and Admit refuses it as an
// unknown one, before any member-admin check.
func TestFileOpOff(t *testing.T) {
	if FileOpOn {
		t.Skip("file operations are on")
	}
	if OpFile.valid() {
		t.Fatal("OpFile is valid while off")
	}
	for _, id := range []Identity{{Member: true}, {Member: true, HoldsAdmins: true}, {ElevatedAdmin: true}} {
		if err := Admit(OpFile, id); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("Admit(OpFile, %+v) = %v, want ErrNotAllowed", id, err)
		}
		if err, want := Admit(OpFile, id), Admit(Op("nothing"), id); err != want {
			t.Errorf("Admit(OpFile, %+v) = %v; an unknown op's is %v", id, err, want)
		}
	}
}
