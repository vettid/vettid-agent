// Package channel is the local channel between the stub and the
// connector service of the separate-account mode (AGENT-PLAN §2 AG14,
// §6 A3.10a; AGENT-SEPARATE-ACCOUNT §2, §4).
//
// On Windows it is a named pipe, \\.\pipe\vettid-agent-<n>-<random>
// (pipe_windows.go); on Linux a Unix socket made by systemd,
// /run/vettid-agent/<n>.sock (socket_linux.go, A5.6).
//
// A connection starts with a hello each way, one line of JSON: the
// client names its operation (Op) and its version, the server answers
// with its version or a refusal. Each end refuses a peer of another
// version. After the hello the channel carries the operation's bytes
// unchanged: for OpMCP, MCP messages framed as on stdio. No file
// descriptors or handles cross it, and the server takes no path or
// configuration from the client: the pairing is chosen by the channel's
// name alone.
package channel

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// Op is what a client asks the service for.
type Op string

// The operations. Tools (OpMCP) are for the member only; OpPair,
// OpForget, OpShare, OpLive and OpRunners for an elevated administrator only;
// OpStatus for either (Admit).
const (
	OpMCP    Op = "mcp"
	OpStatus Op = "status"
	OpPair   Op = "pair"
	OpForget Op = "forget"
	// OpLive is the elevated sweep's read-only query: the live runs'
	// jobs and the slots with a create in progress
	// (AGENT-SEPARATE-ACCOUNT §3, the elevated status and repair sweep).
	OpLive Op = "live"
	// OpRunners carries the pairing's runner passwords to the service,
	// which keeps them under its own DPAPI (AGENT-PLAN A3.10c).
	OpRunners Op = "runners"
	// OpShare gives the pairing's runner accounts access to a folder the
	// administrator names, or takes it back (AGENT-PLAN A5.5a): the service
	// records the share and hands out the runners' SIDs, and the elevated
	// client writes the folder's access list.
	OpShare Op = "share"
	// OpFile carries one file between the stub and the service: for now
	// a git transfer's bundle, either way (AGENT-PLAN §4.9 "Git
	// transfers", "The bundle's way"); the kind is in the request
	// (internal/filexfer). For the member only, as tools; unknown while
	// FileOpOn is false.
	OpFile Op = "file"
)

// FileOpOn is the one switch of git transfers (AGENT-PLAN A3.10e): while
// it is false OpFile is no operation (a hello naming it is refused as
// on a channel without it), the service offers no leash.git_transfer and
// the stub passes bytes as it did before transfers. It stays false
// until a whole push with https to a real server and the
// runner-environment test in CI's elevated job pass, and the owner
// decides.
const FileOpOn = false

func (o Op) valid() bool {
	switch o {
	case OpMCP, OpStatus, OpPair, OpForget, OpLive, OpRunners, OpShare:
		return true
	case OpFile:
		return FileOpOn
	}
	return testOps[o]
}

// testOps are the operations only a runtest build knows (an elevated
// administrator's, like OpLive): empty in every other build, which
// refuses them as unknown.
var testOps = map[Op]bool{}

// Identity is who a client is, as the server reads it from the client's
// token (never from anything the client says, and never by its process
// id).
type Identity struct {
	// Member: the client's user is the member the pairing is bound to.
	Member bool
	// User is the client's token user as a SID string (Windows; empty
	// elsewhere): what a kept run's answer is bound to.
	User string
	// ElevatedAdmin: the client's token has the Administrators group
	// enabled and is at high integrity or above (System included).
	ElevatedAdmin bool
	// HoldsAdmins: the client's token holds the Administrators group at
	// all, enabled or deny-only (an administrator's filtered token under
	// UAC holds it deny-only).
	HoldsAdmins bool
	// UACOff: User Account Control is not in force on this computer, as
	// the server reads it when it identifies the client (EnableLUA is not
	// the DWORD 1, or can't be read): then an administrator's every
	// program runs elevated.
	UACOff bool
	// MemberBuiltinAdmin: the member is the built-in Administrator (RID
	// 500), whose every program runs elevated.
	MemberBuiltinAdmin bool
}

// Admit reports whether a client may run op: the member for tools, unless
// the member is an administrator (ErrMemberIsAdmin: the connector's own
// account protects its keys only from a standard account; owner decision
// a, GC #15862); the member for status; an elevated administrator for
// pair, forget, share, the live query and status, never for tools unless they
// are the member too (AGENT-PLAN §6 A3.10a, the lead's call). pair,
// forget, share and the live query from the member's normal process are refused
// whatever the client says.
func Admit(op Op, id Identity) error {
	switch op {
	case OpMCP, OpFile:
		if op == OpFile && !FileOpOn {
			return ErrNotAllowed
		}
		if id.Member && id.HoldsAdmins {
			return ErrMemberIsAdmin
		}
		if id.Member {
			return nil
		}
	case OpStatus:
		if id.Member || id.ElevatedAdmin {
			return nil
		}
	case OpPair, OpForget, OpShare:
		// An elevated client is judged by its token's integrity, which
		// means nothing when User Account Control is off or the member is
		// the built-in Administrator: the member's own programs then run
		// elevated (AGENT-PLAN §6 A5.5, "the service repeats the EnableLUA
		// and RID 500 check").
		if id.ElevatedAdmin && (id.UACOff || id.MemberBuiltinAdmin) {
			return ErrElevationUnproven
		}
		// A member whose token holds Administrators (added after install)
		// is refused pair, as it is refused tools: a program of theirs can
		// elevate through a known User Account Control bypass, without a
		// prompt. It may still forget the pairing, elevated (owner decision
		// a, GC #27295; AGENT-PLAN 0.1.31, A5.5).
		// share is refused to such a member too (chosen; not in the spec):
		// its runs are refused, so a share would serve nothing.
		if (op == OpPair || op == OpShare) && id.Member && id.HoldsAdmins {
			return ErrMemberIsAdmin
		}
		if id.ElevatedAdmin {
			return nil
		}
	case OpLive, OpRunners:
		if id.ElevatedAdmin {
			return nil
		}
	default:
		if testOps[op] && id.ElevatedAdmin {
			return nil
		}
	}
	return ErrNotAllowed
}

// Refusal codes in the server's hello.
const (
	codeNotAllowed     = "not_allowed"
	codeVersionsDiffer = "versions_differ"
	codeInUse          = "in_use"
	codeBadHello       = "bad_hello"
	codeBusy           = "busy"
	codeMemberIsAdmin  = "member_is_admin"
)

// Errors a client or server sees.
var (
	// ErrElevationUnproven: pair, forget or share from an elevated administrator,
	// refused because User Account Control is off or the member is the
	// built-in Administrator, so being elevated proves nothing. The client
	// learns only not_allowed.
	ErrElevationUnproven = errors.New("an elevated client can't be told from the member's own programs")
	// ErrNoService: the channel does not exist (the service is not
	// running, or is not installed).
	ErrNoService = errors.New("the connector service is not running")
	// ErrNotService: something answered on the channel's name, but the
	// channel is not the connector service's (its owner is another
	// account): a squatted name. Nothing is sent to it.
	ErrNotService = errors.New("the channel is not the connector service's")
	// ErrVersionsDiffer: the other end runs another version.
	ErrVersionsDiffer = errors.New("the connector service and this program are different versions")
	// ErrNotAllowed: the service refused this operation to this account.
	ErrNotAllowed = errors.New("this account may not do that on the connector's channel")
	// ErrInUse: another agent app is using the pairing.
	ErrInUse = errors.New("the pairing is in use by another agent app")
	// ErrNameTaken: Listen found the channel's name already taken.
	ErrNameTaken = errors.New("another program took the connector's channel name")
	// ErrBadHello: the peer did not speak the channel's hello.
	ErrBadHello = errors.New("the other end of the connector's channel did not answer as expected")
	// ErrBusy: the service has as many clients as it serves at once.
	ErrBusy = errors.New("the connector service has too many connections open; try again when one has closed")
	// ErrAccessDenied: the channel's access list refused this account at
	// open, or on Windows the pairing's configuration file's did: another
	// user of the computer, or an administrator whose token is not
	// elevated (ErrNotAllowed is the service refusing an operation).
	ErrAccessDenied = errors.New("this account can't open the connector's channel")
	// ErrMemberIsAdmin: the member's token holds Administrators, so the
	// service gives it no tools.
	ErrMemberIsAdmin = errors.New("the member is an administrator on this computer, so the connector service gives it no tools")
)

// refusalCode is the code the server's hello sends for err: ErrInUse,
// ErrVersionsDiffer, ErrBusy, ErrBadHello, or else not_allowed (A3.10b's
// service sends ErrInUse).
func refusalCode(err error) string {
	switch {
	case errors.Is(err, ErrInUse):
		return codeInUse
	case errors.Is(err, ErrVersionsDiffer):
		return codeVersionsDiffer
	case errors.Is(err, ErrMemberIsAdmin):
		return codeMemberIsAdmin
	case errors.Is(err, ErrBusy):
		return codeBusy
	case errors.Is(err, ErrBadHello):
		return codeBadHello
	default:
		return codeNotAllowed
	}
}

func refusalErr(code string) error {
	switch code {
	case codeMemberIsAdmin:
		return ErrMemberIsAdmin
	case codeBusy:
		return ErrBusy
	case codeInUse:
		return ErrInUse
	case codeVersionsDiffer:
		return ErrVersionsDiffer
	case codeNotAllowed:
		return ErrNotAllowed
	default:
		return ErrBadHello
	}
}

// helloVersion is the hello's own format version.
const helloVersion = 1

// maxHello bounds a hello line.
const maxHello = 1024

type clientHello struct {
	Channel int    `json:"vettid_channel"`
	Op      Op     `json:"op"`
	Version string `json:"version"`
}

type serverHello struct {
	Channel int    `json:"vettid_channel"`
	Version string `json:"version"`
	Refused string `json:"refused,omitempty"`
}

// readLine reads one hello line a byte at a time, so that nothing after
// it is consumed: the operation's bytes follow on the same stream.
func readLine(r io.Reader) ([]byte, error) {
	var b [1]byte
	var line []byte
	for len(line) <= maxHello {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			// The peer left, or the line was cut short however it ended
			// (end of file, a pipe closed, a deadline).
			return nil, fmt.Errorf("%w: %w", ErrBadHello, err)
		}
		if b[0] == '\n' {
			return line, nil
		}
		line = append(line, b[0])
	}
	return nil, ErrBadHello
}

func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// clientHandshake sends the client's hello and reads the server's. A
// refusal, or a server of another version, is an error. The server may
// refuse before it reads the hello (Windows: a client it identified as
// neither the member nor an administrator, or one beyond maxConns) and
// close its end, so the hello's write can fail: the answer is read all
// the same, and only if there is none is the write's error returned.
func clientHandshake(rw io.ReadWriter, op Op, version string) error {
	werr := writeLine(rw, clientHello{Channel: helloVersion, Op: op, Version: version})
	line, err := readLine(rw)
	if err != nil {
		if werr != nil {
			return werr
		}
		return err
	}
	var h serverHello
	if json.Unmarshal(line, &h) != nil || h.Channel != helloVersion {
		return ErrBadHello
	}
	if h.Refused != "" {
		return refusalErr(h.Refused)
	}
	if h.Version != version {
		return ErrVersionsDiffer
	}
	return nil
}

// readClientHello reads a client's hello. A malformed one, or one of
// another version, is answered with a refusal and returned as an error.
func readClientHello(rw io.ReadWriter, version string) (Op, error) {
	line, err := readLine(rw)
	if err != nil {
		return "", err
	}
	var h clientHello
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if d.Decode(&h) != nil || h.Channel != helloVersion || !h.Op.valid() {
		_ = refuse(rw, version, ErrBadHello)
		return "", ErrBadHello
	}
	if h.Version != version {
		_ = refuse(rw, version, ErrVersionsDiffer)
		return "", ErrVersionsDiffer
	}
	return h.Op, nil
}

func refuse(w io.Writer, version string, err error) error {
	return writeLine(w, serverHello{Channel: helloVersion, Version: version, Refused: refusalCode(err)})
}

func accept(w io.Writer, version string) error {
	return writeLine(w, serverHello{Channel: helloVersion, Version: version})
}

// nameRE is a pairing's name (chosen; not in the spec): it becomes part
// of a service name, an account name and a pipe name.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidName reports whether n can name a pairing. A name Windows reserves
// for a device (con, prn, aux, nul, com0 to com9, lpt0 to lpt9) is
// refused on every platform, so a name means the same everywhere: on
// Windows `<n>.json` in the configuration folder would open the device
// (AGENT-PLAN §6 A5.5).
func ValidName(n string) bool { return nameRE.MatchString(n) && !reservedName(n) }

// reservedName reports whether n is a Windows device name.
func reservedName(n string) bool {
	switch n {
	case "con", "prn", "aux", "nul":
		return true
	}
	return len(n) == 4 && (n[:3] == "com" || n[:3] == "lpt") && n[3] >= '0' && n[3] <= '9'
}

// AccountHash is the short hash in pairing n's account names: the first 8
// hexadecimal digits of the SHA-256 of n (AGENT-PLAN §6 A3.10a (8)).
func AccountHash(n string) string {
	sum := sha256.Sum256([]byte(n))
	return hex.EncodeToString(sum[:4])
}

// ConnectorUser is the Linux system user pairing n's connector service
// runs as, vettid-c-<hash> (A5.6).
func ConnectorUser(n string) string { return "vettid-c-" + AccountHash(n) }

// RunnerUser is the Linux system user of pairing n's run slot (1 or 2),
// vettid-r-<hash>-<slot> (A5.6).
func RunnerUser(n string, slot int) string {
	return fmt.Sprintf("vettid-r-%s-%d", AccountHash(n), slot)
}

// MemberGroup is the Linux group that holds only pairing n's member and
// owns the channel's socket, vettid-m-<hash> (chosen; not in the spec;
// AGENT-LINUX-RUNTIME §2).
func MemberGroup(n string) string { return "vettid-m-" + AccountHash(n) }

// ServiceName is the Windows service of pairing n.
func ServiceName(n string) string { return "vettid-agent-" + n }

// ServiceSID returns the SID of the virtual service account
// NT SERVICE\<service>, in string form: S-1-5-80 followed by the SHA-1
// of the service's name in upper case, as UTF-16LE, read as five
// little-endian 32-bit numbers. It is what Windows gives that account,
// so the stub can check the channel's owner without asking anything the
// channel's other end could answer.
func ServiceSID(service string) string {
	u := utf16.Encode([]rune(strings.ToUpper(service)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	sum := sha1.Sum(b)
	var s strings.Builder
	s.WriteString("S-1-5-80")
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&s, "-%d", binary.LittleEndian.Uint32(sum[4*i:]))
	}
	return s.String()
}

// pipeRE is the pipe name of pairing n: vettid-agent-<n>-<random>, the
// random part 32 lowercase hexadecimal digits (chosen; not in the spec).
func validPipe(n, pipe string) bool {
	p := `vettid-agent-` + regexp.QuoteMeta(n) + `-[0-9a-f]{32}`
	ok, _ := regexp.MatchString(`^`+p+`$`, pipe)
	return ValidName(n) && ok
}

// DialConfig configures Dial.
type DialConfig struct {
	// Pipe is the channel's name (ReadPipe): on Windows the pipe's name,
	// without \\.\pipe\; on Linux the socket's path.
	Pipe string
	// Service is the account the channel's owner must be
	// (ServiceAccount): on Windows the connector service's SID, on Linux
	// the connector's system user.
	Service string
	Op      Op
	Version string
	// Wait bounds the wait for a free instance (default 5 s).
	Wait time.Duration

	dirUID    *uint32 // Linux tests only: the uid the socket's folder must have, in place of root
	anonymous bool    // tests only: allow the server only anonymous
	server    string  // tests only: open the pipe through this computer's name, as a remote client
}

// RefusalClass names why a client was refused, as a fixed word for a log:
// never the error's own text, which can name a pipe, a path or a SID.
func RefusalClass(err error) string {
	switch {
	case errors.Is(err, ErrElevationUnproven):
		return "elevation_unproven"
	case errors.Is(err, ErrMemberIsAdmin):
		return "member_is_admin"
	case errors.Is(err, ErrNotAllowed):
		return "not_allowed"
	case errors.Is(err, ErrBusy):
		return "busy"
	case errors.Is(err, ErrVersionsDiffer):
		return "versions_differ"
	case errors.Is(err, ErrBadHello):
		return "bad_hello"
	}
	return "other"
}
