//go:build linux

package busask

// The real Bus (ask.go): a private connection to the system bus with
// EXTERNAL authentication, github.com/godbus/dbus/v5. This is the only file
// of the module that imports it, besides its test; the run helper never
// uses the bus (AGENT-LINUX-RUNTIME §11.4).
//
// Everything a reply carries is untrusted input to a root process: each
// body is checked for its exact Go types (godbus decodes by the message's
// own signature, so a wrong signature gives other types), strings must be
// valid UTF-8 and short, lists are bounded, and a reply that isn't exactly
// what the interface says is ErrBadReply, never a partial value. No signal
// is subscribed, and nothing is auto-started but polkitd by BackendVersion.

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// SystemBusAddress is the system bus's socket, fixed: the environment's
// DBUS_SYSTEM_BUS_ADDRESS is not read by a root service.
const SystemBusAddress = "unix:path=/run/dbus/system_bus_socket"

// systemBusAddress is SystemBusAddress; a seam of the tests.
var systemBusAddress = SystemBusAddress

const (
	polkitName   = "org.freedesktop.PolicyKit1"
	polkitPath   = "/org/freedesktop/PolicyKit1/Authority"
	polkitIface  = "org.freedesktop.PolicyKit1.Authority"
	loginName    = "org.freedesktop.login1"
	loginPath    = "/org/freedesktop/login1"
	loginManager = "org.freedesktop.login1.Manager"
	propsGet     = "org.freedesktop.DBus.Properties.Get"
	sessionPfx   = "/org/freedesktop/login1/session/"
	userPfx      = "/org/freedesktop/login1/user/"
	seatPfx      = "/org/freedesktop/login1/seat/"
	tmpAuthKey   = "polkit.temporary_authorization_id"
)

// dbusBus is the Bus over one connection.
type dbusBus struct {
	c    *dbus.Conn
	addr string
}

// OpenSystemBus connects, authenticates and says Hello, all under ctx: when
// ctx ends the connection closes and every blocked call returns.
//
// The one call that sends a descriptor, polkitd's CheckAuthorization with a
// pidfd as the subject, uses a connection of its own that lives for that call
// (withDescriptors); every other connection doesn't negotiate descriptor
// passing, this one included. The hop's start passes none.
func OpenSystemBus(ctx context.Context) (Bus, error) {
	b, err := openBusAt(ctx, systemBusAddress, false)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// openBusAt connects to the bus at the address, authenticates as this
// process's effective uid and says Hello, all under ctx. Without fds the
// connection is made with dbus.NewConn, which never negotiates descriptor
// passing, so the bus delivers none to it (and a call of ours can't send
// one); with fds it is made with dbus.Dial, which negotiates it.
func openBusAt(ctx context.Context, addr string, fds bool) (*dbusBus, error) {
	if fds {
		conn, err := dbus.Dial(addr, dbus.WithContext(ctx))
		if err != nil {
			return nil, err
		}
		return authBus(conn, addr)
	}
	path, ok := strings.CutPrefix(addr, "unix:path=")
	if !ok || path == "" || strings.ContainsAny(path, ",;") {
		return nil, errors.New("not a unix bus address")
	}
	nc, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	conn, err := dbus.NewConn(nc, dbus.WithContext(ctx))
	if err != nil {
		nc.Close()
		return nil, err
	}
	return authBus(conn, addr)
}

// onShortConn is set by tests to see each connection withDescriptors makes.
var onShortConn func(*dbusBus)

// onShortEnd is set by tests to see how long each such connection lived.
var onShortEnd func(time.Duration)

// withDescriptors makes fn's one call on a connection of its own that
// negotiates descriptor passing, and closes it as soon as fn returns (or ctx
// ends, which closes it too).
func (b *dbusBus) withDescriptors(ctx context.Context, fn func(*dbusBus) ([]any, error)) ([]any, error) {
	s, err := openBusAt(ctx, b.addr, true)
	if err != nil {
		return nil, err
	}
	begun := time.Now()
	defer func() {
		s.Close()
		if onShortEnd != nil {
			onShortEnd(time.Since(begun))
		}
	}()
	if onShortConn != nil {
		onShortConn(s)
	}
	return fn(s)
}

func authBus(conn *dbus.Conn, addr string) (*dbusBus, error) {
	if err := conn.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Geteuid()))}); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.Hello(); err != nil {
		conn.Close()
		return nil, err
	}
	return &dbusBus{c: conn, addr: addr}, nil
}

func (b *dbusBus) Close() { b.c.Close() }

// call makes one method call under ctx. Only BackendVersion may start a
// service; every other call carries FlagNoAutoStart.
func (b *dbusBus) call(ctx context.Context, dest, path, method string, flags dbus.Flags, args ...any) ([]any, error) {
	call := b.c.Object(dest, dbus.ObjectPath(path)).CallWithContext(ctx, method, flags, args...)
	if call.Err != nil {
		return nil, mapErr(call.Err)
	}
	return call.Body, nil
}

// mapErr turns a bus error into the seam's errors where they matter.
func mapErr(err error) error {
	var de dbus.Error
	if errors.As(err, &de) {
		switch de.Name {
		case "org.freedesktop.login1.NoSuchSession":
			return ErrNoSuchSession
		case "org.freedesktop.login1.NoSuchUser":
			return ErrNoSuchUser
		case "org.freedesktop.DBus.Error.NameHasNoOwner":
			return ErrNoOwner
		}
	}
	return err
}

// getString reads a string property: its reply is exactly one variant
// holding a string.
func (b *dbusBus) getString(ctx context.Context, dest, path, iface, prop string, flags dbus.Flags) (string, error) {
	body, err := b.call(ctx, dest, path, propsGet, flags, iface, prop)
	if err != nil {
		return "", err
	}
	return decodeStringProp(body)
}

func (b *dbusBus) BackendVersion(ctx context.Context) (string, error) {
	// No flag: this is the call that may activate polkitd (§5.2 step 1).
	return b.getString(ctx, polkitName, polkitPath, polkitIface, "BackendVersion", 0)
}

func (b *dbusBus) PolkitPID(ctx context.Context) (uint32, error) {
	body, err := b.call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.GetConnectionUnixProcessID", dbus.FlagNoAutoStart, polkitName)
	if err != nil {
		return 0, err
	}
	if len(body) != 1 {
		return 0, ErrBadReply
	}
	pid, ok := body[0].(uint32)
	if !ok {
		return 0, ErrBadReply
	}
	return pid, nil
}

func (b *dbusBus) PolkitNames(ctx context.Context) (bool, bool, error) {
	body, err := b.call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner", dbus.FlagNoAutoStart, polkitName)
	if err != nil {
		return false, false, err
	}
	if len(body) != 1 {
		return false, false, ErrBadReply
	}
	has, ok := body[0].(bool)
	if !ok {
		return false, false, ErrBadReply
	}
	body, err = b.call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.ListActivatableNames", dbus.FlagNoAutoStart)
	if err != nil {
		return false, false, err
	}
	names, err := decodeNames(body)
	if err != nil {
		return false, false, err
	}
	for _, n := range names {
		if n == polkitName {
			return has, true, nil
		}
	}
	return has, false, nil
}

func (b *dbusBus) ListSessions(ctx context.Context) ([]Session, error) {
	body, err := b.call(ctx, loginName, loginPath, loginManager+".ListSessions", dbus.FlagNoAutoStart)
	if err != nil {
		if isNoService(err) {
			return nil, ErrNoLogind
		}
		return nil, err
	}
	return decodeSessions(body)
}

// isNoService: no org.freedesktop.login1 on the bus (and none that
// FlagNoAutoStart would start).
func isNoService(err error) bool {
	var de dbus.Error
	return errors.As(err, &de) && (de.Name == "org.freedesktop.DBus.Error.ServiceUnknown" || de.Name == "org.freedesktop.DBus.Error.NameHasNoOwner")
}

func (b *dbusBus) SessionClass(ctx context.Context, s Session) (string, error) {
	if !strings.HasPrefix(s.Path, sessionPfx) {
		return "", ErrBadReply
	}
	v, err := b.getString(ctx, loginName, s.Path, "org.freedesktop.login1.Session", "Class", dbus.FlagNoAutoStart)
	return v, vanished(err, ErrNoSuchSession)
}

// vanished: a property read on an object that has just gone is answered
// with UnknownObject (sd-bus, measured), not logind's NoSuchSession; it
// means the same here. UnknownInterface and UnknownMethod are read the
// same, since a vanished object may be answered either way.
func vanished(err, as error) error {
	var de dbus.Error
	if errors.As(err, &de) {
		switch de.Name {
		case "org.freedesktop.DBus.Error.UnknownObject", "org.freedesktop.DBus.Error.UnknownInterface",
			"org.freedesktop.DBus.Error.UnknownMethod":
			return as
		}
	}
	return err
}

func (b *dbusBus) SessionLeader(ctx context.Context, s Session) (uint32, error) {
	if !strings.HasPrefix(s.Path, sessionPfx) {
		return 0, ErrBadReply
	}
	body, err := b.call(ctx, loginName, s.Path, propsGet, dbus.FlagNoAutoStart, "org.freedesktop.login1.Session", "Leader")
	if err != nil {
		return 0, vanished(err, ErrNoSuchSession)
	}
	return decodeUint32Prop(body)
}

func (b *dbusBus) UserActive(ctx context.Context, uid uint32) (bool, error) {
	body, err := b.call(ctx, loginName, loginPath, loginManager+".GetUser", dbus.FlagNoAutoStart, uid)
	if err != nil {
		return false, err
	}
	if len(body) != 1 {
		return false, ErrBadReply
	}
	p, ok := body[0].(dbus.ObjectPath)
	if !ok || !strings.HasPrefix(string(p), userPfx) || !dbus.ObjectPath(p).IsValid() {
		return false, ErrBadReply
	}
	state, err := b.getString(ctx, loginName, string(p), "org.freedesktop.login1.User", "State", dbus.FlagNoAutoStart)
	if err != nil {
		return false, vanished(err, ErrNoSuchUser)
	}
	return state == "active", nil
}

// SessionSeat reads the Session's Seat property, `(so)`: the id and path of
// its seat, or "" and "/" for none (§11.4 "One polkit question for each kind
// of subject", point 1).
func (b *dbusBus) SessionSeat(ctx context.Context, s Session) (string, error) {
	if !strings.HasPrefix(s.Path, sessionPfx) {
		return "", ErrBadReply
	}
	body, err := b.call(ctx, loginName, s.Path, propsGet, dbus.FlagNoAutoStart, "org.freedesktop.login1.Session", "Seat")
	if err != nil {
		return "", vanished(err, ErrNoSuchSession)
	}
	return decodeSeatProp(body)
}

// decodeSeatProp is Properties.Get's reply for the Session's Seat: the seat's
// id and path, or "" and "/" for none.
func decodeSeatProp(body []any) (string, error) {
	if len(body) != 1 {
		return "", ErrBadReply
	}
	v, ok := body[0].(dbus.Variant)
	if !ok {
		return "", ErrBadReply
	}
	r, ok := v.Value().([]any)
	if !ok || len(r) != 2 {
		return "", ErrBadReply
	}
	id, ok1 := r[0].(string)
	path, ok2 := r[1].(dbus.ObjectPath)
	if !ok1 || !ok2 {
		return "", ErrBadReply
	}
	if id == "" {
		if path != "/" {
			return "", ErrBadReply
		}
		return "", nil
	}
	if !okString(id) || !strings.HasPrefix(string(path), seatPfx) || !path.IsValid() || len(path) > 256 {
		return "", ErrBadReply
	}
	return id, nil
}

// UserDisplay reads the User's Display property (the session logind names
// as the member's display session) of the member's logind user. A uid logind
// doesn't know is signed in nowhere, "" too.
func (b *dbusBus) UserDisplay(ctx context.Context, uid uint32) (string, error) {
	body, err := b.call(ctx, loginName, loginPath, loginManager+".GetUser", dbus.FlagNoAutoStart, uid)
	if err != nil {
		if errors.Is(err, ErrNoSuchUser) {
			return "", nil
		}
		return "", err
	}
	if len(body) != 1 {
		return "", ErrBadReply
	}
	p, ok := body[0].(dbus.ObjectPath)
	if !ok || !strings.HasPrefix(string(p), userPfx) || !dbus.ObjectPath(p).IsValid() {
		return "", ErrBadReply
	}
	body, err = b.call(ctx, loginName, string(p), propsGet, dbus.FlagNoAutoStart, "org.freedesktop.login1.User", "Display")
	if err != nil {
		if err = vanished(err, ErrNoSuchUser); errors.Is(err, ErrNoSuchUser) {
			return "", nil
		}
		return "", err
	}
	return decodeDisplayProp(body)
}

// decodeDisplayProp is Properties.Get's reply for the User's Display, `(so)`:
// the session's id and path, or "" and "/" for none.
func decodeDisplayProp(body []any) (string, error) {
	if len(body) != 1 {
		return "", ErrBadReply
	}
	v, ok := body[0].(dbus.Variant)
	if !ok {
		return "", ErrBadReply
	}
	r, ok := v.Value().([]any)
	if !ok || len(r) != 2 {
		return "", ErrBadReply
	}
	id, ok1 := r[0].(string)
	path, ok2 := r[1].(dbus.ObjectPath)
	if !ok1 || !ok2 {
		return "", ErrBadReply
	}
	if id == "" {
		if path != "/" {
			return "", ErrBadReply
		}
		return "", nil
	}
	if !okSessionID(id) || !strings.HasPrefix(string(path), sessionPfx) || !path.IsValid() || len(path) > 256 {
		return "", ErrBadReply
	}
	return id, nil
}

func (b *dbusBus) EnumerateActions(ctx context.Context) (map[string]admincheck.Action, error) {
	body, err := b.call(ctx, polkitName, polkitPath, polkitIface+".EnumerateActions", dbus.FlagNoAutoStart, "")
	if err != nil {
		return nil, err
	}
	return decodeActions(body)
}

// subjectValue is polkit's (sa{sv}) Subject.
type subjectValue struct {
	Kind    string
	Details map[string]dbus.Variant
}

func (b *dbusBus) CheckAuthorization(ctx context.Context, s Subject, action string) (CheckReply, error) {
	sv := subjectValue{Kind: "unix-process"}
	if s.Pidfd != nil {
		// A pidfd root opened, passed as a unix fd: polkitd counts only
		// such a handle as safe (§11.4). The file stays open until the
		// call returns.
		sv.Details = map[string]dbus.Variant{
			"pidfd": dbus.MakeVariant(dbus.UnixFD(s.Pidfd.Fd())),
			"uid":   dbus.MakeVariant(int32(s.UID)),
		}
	} else {
		sv.Details = map[string]dbus.Variant{
			"pid":        dbus.MakeVariant(uint32(s.PID)),
			"start-time": dbus.MakeVariant(s.Start),
			"uid":        dbus.MakeVariant(int32(s.UID)),
		}
	}
	// flags 0: no user interaction; cancellation id "": none.
	check := func(c *dbusBus) ([]any, error) {
		return c.call(ctx, polkitName, polkitPath, polkitIface+".CheckAuthorization", dbus.FlagNoAutoStart,
			sv, action, map[string]string{}, uint32(0), "")
	}
	var body []any
	var err error
	if s.Pidfd != nil {
		// the one call that sends a descriptor: a connection of its own
		body, err = b.withDescriptors(ctx, check)
	} else {
		body, err = check(b)
	}
	runtime.KeepAlive(s.Pidfd)
	if err != nil {
		return CheckReply{}, err
	}
	return decodeCheck(body)
}

// ---- reply validation ----

// okText is the same for an action's free text (description, message,
// vendor, URL, icon), where a long translation is allowed: MaxText bytes.
func okText(s string) bool {
	return len(s) <= MaxText && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// decodeStringProp is Properties.Get's reply for a string property.
func decodeStringProp(body []any) (string, error) {
	if len(body) != 1 {
		return "", ErrBadReply
	}
	v, ok := body[0].(dbus.Variant)
	if !ok {
		return "", ErrBadReply
	}
	s, ok := v.Value().(string)
	if !ok || !okString(s) {
		return "", ErrBadReply
	}
	return s, nil
}

// decodeUint32Prop is Properties.Get's reply for a uint32 property.
func decodeUint32Prop(body []any) (uint32, error) {
	if len(body) != 1 {
		return 0, ErrBadReply
	}
	v, ok := body[0].(dbus.Variant)
	if !ok {
		return 0, ErrBadReply
	}
	n, ok := v.Value().(uint32)
	if !ok {
		return 0, ErrBadReply
	}
	return n, nil
}

// decodeNames is ListActivatableNames's `as`.
func decodeNames(body []any) ([]string, error) {
	if len(body) != 1 {
		return nil, ErrBadReply
	}
	l, ok := body[0].([]string)
	if !ok || len(l) > MaxNames {
		return nil, ErrBadReply
	}
	for _, s := range l {
		if !okString(s) {
			return nil, ErrBadReply
		}
	}
	return l, nil
}

// okSessionID: what logind's ids are made of, and short.
func okSessionID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// decodeSessions is ListSessions's `a(susso)`: id, uid, user, seat, path.
func decodeSessions(body []any) ([]Session, error) {
	if len(body) != 1 {
		return nil, ErrBadReply
	}
	rows, ok := body[0].([][]any)
	if !ok || len(rows) > MaxSessions {
		return nil, ErrBadReply
	}
	out := make([]Session, 0, len(rows))
	for _, r := range rows {
		if len(r) != 5 {
			return nil, ErrBadReply
		}
		id, ok1 := r[0].(string)
		uid, ok2 := r[1].(uint32)
		user, ok3 := r[2].(string)
		seat, ok4 := r[3].(string)
		path, ok5 := r[4].(dbus.ObjectPath)
		if !(ok1 && ok2 && ok3 && ok4 && ok5) || !okSessionID(id) || !okString(user) || !okString(seat) ||
			!strings.HasPrefix(string(path), sessionPfx) || !path.IsValid() || len(path) > 256 {
			return nil, ErrBadReply
		}
		out = append(out, Session{ID: id, UID: uid, Seat: seat, Path: string(path)})
	}
	return out, nil
}

// decodeCheck is CheckAuthorization's `(bba{ss})`.
func decodeCheck(body []any) (CheckReply, error) {
	if len(body) != 1 {
		return CheckReply{}, ErrBadReply
	}
	r, ok := body[0].([]any)
	if !ok || len(r) != 3 {
		return CheckReply{}, ErrBadReply
	}
	auth, ok1 := r[0].(bool)
	chal, ok2 := r[1].(bool)
	det, ok3 := r[2].(map[string]string)
	if !(ok1 && ok2 && ok3) || len(det) > MaxAnnotations || (auth && chal) {
		return CheckReply{}, ErrBadReply
	}
	for k, v := range det {
		if !okString(k) || !okString(v) {
			return CheckReply{}, ErrBadReply
		}
	}
	return CheckReply{Authorized: auth, Challenge: chal, Temporary: det[tmpAuthKey] != ""}, nil
}

// implicit maps polkit's ImplicitAuthorization enum (polkitimplicitauthorization.h:
// NOT_AUTHORIZED 0, AUTHENTICATION_REQUIRED 1, ADMINISTRATOR_AUTHENTICATION_REQUIRED 2,
// the two retained forms 3 and 4, AUTHORIZED 5) to its word; anything past
// 5 is not allowed. (UNKNOWN, -1, can't come as a uint32.)
func implicit(v uint32) (admincheck.Default, bool) {
	switch v {
	case 0:
		return admincheck.No, true
	case 1:
		return admincheck.AuthSelf, true
	case 2:
		return admincheck.AuthAdmin, true
	case 3:
		return admincheck.AuthSelfKeep, true
	case 4:
		return admincheck.AuthAdminKeep, true
	case 5:
		return admincheck.Yes, true
	}
	return "", false
}

// decodeActions is EnumerateActions's `a(ssssssuuua{ss})`: id, description,
// message, vendor, vendor url, icon, implicit any, inactive, active,
// annotations (as pkaction reads it). The exec.path, exec.argv1 and imply
// annotations are kept, the imply list split on single spaces as polkitd
// does.
func decodeActions(body []any) (map[string]admincheck.Action, error) {
	if len(body) != 1 {
		return nil, ErrBadReply
	}
	rows, ok := body[0].([][]any)
	if !ok || len(rows) > MaxActions {
		return nil, ErrBadReply
	}
	out := make(map[string]admincheck.Action, len(rows))
	for _, r := range rows {
		if len(r) != 10 {
			return nil, ErrBadReply
		}
		var str [6]string
		for i := range str {
			s, ok := r[i].(string)
			// the id (field 0) is tight; the free text is looser
			if !ok || (i == 0 && !okString(s)) || (i > 0 && !okText(s)) {
				return nil, ErrBadReply
			}
			str[i] = s
		}
		var def [3]admincheck.Default
		for i := range def {
			u, ok := r[6+i].(uint32)
			if !ok {
				return nil, ErrBadReply
			}
			if def[i], ok = implicit(u); !ok {
				return nil, ErrBadReply
			}
		}
		ann, ok := r[9].(map[string]string)
		if !ok || len(ann) > MaxAnnotations || str[0] == "" {
			return nil, ErrBadReply
		}
		if _, dup := out[str[0]]; dup {
			return nil, ErrBadReply
		}
		a := admincheck.Action{ID: str[0], Any: def[0], Inactive: def[1], Active: def[2]}
		for k, v := range ann {
			if !okString(k) || !okString(v) {
				return nil, ErrBadReply
			}
			switch k {
			case "org.freedesktop.policykit.exec.path":
				a.ExecPath = v
			case "org.freedesktop.policykit.exec.argv1":
				a.ExecArgv1 = v
			case "org.freedesktop.policykit.imply":
				for _, id := range strings.Split(v, " ") {
					if id != "" {
						a.Implies = append(a.Implies, id)
					}
				}
			}
		}
		out[a.ID] = a
	}
	return out, nil
}

// UserManagerPID is the MainPID of user@<uid>.service, read from the systemd
// manager over the system bus on a connection of its own (the unit is looked
// up, never started). Any failure, a unit that is not loaded, or a pid that
// is not above 1, is an error.
func UserManagerPID(ctx context.Context, uid uint32) (int, error) {
	bus, err := OpenSystemBus(ctx)
	if err != nil {
		return 0, err
	}
	defer bus.Close()
	b, ok := bus.(*dbusBus)
	if !ok {
		return 0, ErrBadReply
	}
	const sd = "org.freedesktop.systemd1"
	body, err := b.call(ctx, sd, "/org/freedesktop/systemd1", sd+".Manager.GetUnit", dbus.FlagNoAutoStart,
		"user@"+strconv.FormatUint(uint64(uid), 10)+".service")
	if err != nil {
		return 0, err
	}
	if len(body) != 1 {
		return 0, ErrBadReply
	}
	p, ok := body[0].(dbus.ObjectPath)
	if !ok || !strings.HasPrefix(string(p), "/org/freedesktop/systemd1/unit/") || !p.IsValid() {
		return 0, ErrBadReply
	}
	body, err = b.call(ctx, sd, string(p), propsGet, dbus.FlagNoAutoStart, sd+".Service", "MainPID")
	if err != nil {
		return 0, err
	}
	pid, err := decodeUint32Prop(body)
	if err != nil || pid <= 1 || pid > 1<<22 {
		return 0, ErrBadReply
	}
	return int(pid), nil
}
