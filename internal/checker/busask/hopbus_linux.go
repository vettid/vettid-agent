//go:build linux

package busask

// The calls the hop makes to a systemd manager (AGENT-LINUX-RUNTIME §11.4):
// the checker to the system manager, the hop to the member's own. The same
// rules as bus_linux.go: every reply is type-checked exactly and a reply
// that is not what the interface says is ErrBadReply.

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// ErrNoUnit: the manager has no such unit loaded (a unit that ended and was
// collected is not loaded any more).
var ErrNoUnit = errors.New("no such unit")

// ErrNoManager: user@<uid>.service is not active, so there is no manager of
// the member's to hop to; it is never started for this.
var ErrNoManager = errors.New("the member's service manager is not running")

// Prop is one property of a transient unit, (sv) on the bus.
type Prop struct {
	Name  string
	Value dbus.Variant
}

// ExecStart is one command of a transient service, (sasb) on the bus.
type ExecStart struct {
	Path          string
	Argv          []string
	IgnoreFailure bool
}

// auxUnit is StartTransientUnit's (sa(sv)); none is ever sent.
type auxUnit struct {
	Name  string
	Props []Prop
}

// UnitState is what the checker reads of a loaded unit.
type UnitState struct {
	Active, Sub string
	MainPID     uint32
	// Job is the id of the unit's queued or running job, 0 if none. It is
	// read in the same call as Active: systemd answers GetUnit before it
	// has run its job queue, so a unit whose start is queued reads as
	// inactive with a job (AGENT-LINUX-RUNTIME §11.4, chosen; not in the
	// spec).
	Job uint32
}

// Pending says the unit is not started yet but its start is queued.
func (u UnitState) Pending() bool { return u.Active == "inactive" && u.Job != 0 }

// Ended says the unit is not there to wait for: inactive with no job, or
// failed.
func (u UnitState) Ended() bool {
	return (u.Active == "inactive" && u.Job == 0) || u.Active == "failed"
}

// Systemd is the few calls the hop makes to one systemd manager.
type Systemd interface {
	// State reads a loaded unit; ErrNoUnit if the manager has none by the
	// name. It never loads (never starts) a unit.
	State(ctx context.Context, name string) (UnitState, error)
	// StartTransient starts a transient service with the properties.
	StartTransient(ctx context.Context, name string, props []Prop) error
	// Stop queues the stop of the unit; ErrNoUnit if it is not loaded.
	Stop(ctx context.Context, name string) error
	Close()
}

const (
	sdName  = "org.freedesktop.systemd1"
	sdPath  = "/org/freedesktop/systemd1"
	sdMgr   = sdName + ".Manager"
	sdUnit  = sdName + ".Unit"
	sdSvc   = sdName + ".Service"
	unitPfx = "/org/freedesktop/systemd1/unit/"
)

// sdClient is Systemd over one bus connection.
type sdClient struct{ b *dbusBus }

// OpenSystemd connects to the system manager over the system bus.
func OpenSystemd(ctx context.Context) (Systemd, error) {
	b, err := openBusAt(ctx, systemBusAddress, false)
	if err != nil {
		return nil, err
	}
	return &sdClient{b}, nil
}

func (c *sdClient) Close() { c.b.Close() }

func isNoUnit(err error) bool {
	var de dbus.Error
	return errors.As(err, &de) && (de.Name == sdName+".NoSuchUnit" || de.Name == "org.freedesktop.DBus.Error.UnknownObject")
}

func (c *sdClient) unitPath(ctx context.Context, name string) (string, error) {
	body, err := c.b.call(ctx, sdName, sdPath, sdMgr+".GetUnit", dbus.FlagNoAutoStart, name)
	if err != nil {
		if isNoUnit(err) {
			return "", ErrNoUnit
		}
		return "", err
	}
	if len(body) != 1 {
		return "", ErrBadReply
	}
	p, ok := body[0].(dbus.ObjectPath)
	if !ok || !strings.HasPrefix(string(p), unitPfx) || !p.IsValid() || len(p) > 256 {
		return "", ErrBadReply
	}
	return string(p), nil
}

func (c *sdClient) State(ctx context.Context, name string) (UnitState, error) {
	p, err := c.unitPath(ctx, name)
	if err != nil {
		return UnitState{}, err
	}
	// ActiveState, SubState and Job in one call, so the job can't end between
	// two reads.
	body, err := c.b.call(ctx, sdName, p, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, sdUnit)
	if err != nil {
		return UnitState{}, vanishedUnit(err)
	}
	st, err := decodeUnitProps(body)
	if err != nil {
		return UnitState{}, err
	}
	body, err = c.b.call(ctx, sdName, p, propsGet, dbus.FlagNoAutoStart, sdSvc, "MainPID")
	if err != nil {
		return UnitState{}, vanishedUnit(err)
	}
	if st.MainPID, err = decodeUint32Prop(body); err != nil {
		return UnitState{}, err
	}
	return st, nil
}

// maxUnitProps bounds the properties of a GetAll reply.
const maxUnitProps = 512

// decodeUnitProps is GetAll's `a{sv}` of the Unit interface, of which only
// ActiveState (s), SubState (s) and Job ((uo)) are read, each by its exact
// type; a reply that lacks one or has it in another type is ErrBadReply.
func decodeUnitProps(body []any) (UnitState, error) {
	if len(body) != 1 {
		return UnitState{}, ErrBadReply
	}
	m, ok := body[0].(map[string]dbus.Variant)
	if !ok || len(m) > maxUnitProps {
		return UnitState{}, ErrBadReply
	}
	var st UnitState
	a, ok1 := m["ActiveState"].Value().(string)
	sub, ok2 := m["SubState"].Value().(string)
	job, ok3 := m["Job"].Value().([]any)
	if !(ok1 && ok2 && ok3) || !okString(a) || !okString(sub) || len(job) != 2 {
		return UnitState{}, ErrBadReply
	}
	id, ok4 := job[0].(uint32)
	path, ok5 := job[1].(dbus.ObjectPath)
	if !(ok4 && ok5) || !path.IsValid() || len(path) > 256 || (id == 0) != (path == "/") {
		return UnitState{}, ErrBadReply
	}
	st.Active, st.Sub, st.Job = a, sub, id
	return st, nil
}

// vanishedUnit: a unit collected between the lookup and the read.
func vanishedUnit(err error) error {
	if isNoUnit(err) || errors.Is(vanished(err, ErrNoUnit), ErrNoUnit) {
		return ErrNoUnit
	}
	return err
}

// hasDescriptor says a property carries a unix descriptor.
func hasDescriptor(props []Prop) bool {
	for _, p := range props {
		if _, ok := p.Value.Value().(dbus.UnixFD); ok {
			return true
		}
	}
	return false
}

func (c *sdClient) StartTransient(ctx context.Context, name string, props []Prop) error {
	start := func(b *dbusBus) ([]any, error) {
		return b.call(ctx, sdName, sdPath, sdMgr+".StartTransientUnit", dbus.FlagNoAutoStart,
			name, "fail", props, []auxUnit{})
	}
	var body []any
	var err error
	if hasDescriptor(props) {
		// the one call that sends a descriptor: a connection of its own, which
		// lives for that call; the waiting and stopping stay on this one
		body, err = c.b.withDescriptors(ctx, start)
	} else {
		body, err = start(c.b)
	}
	if err != nil {
		return err
	}
	return decodeJob(body)
}

func (c *sdClient) Stop(ctx context.Context, name string) error {
	body, err := c.b.call(ctx, sdName, sdPath, sdMgr+".StopUnit", dbus.FlagNoAutoStart, name, "replace")
	if err != nil {
		if isNoUnit(err) {
			return ErrNoUnit
		}
		return err
	}
	return decodeJob(body)
}

// decodeJob is StartTransientUnit's and StopUnit's `o`: the job.
func decodeJob(body []any) error {
	if len(body) != 1 {
		return ErrBadReply
	}
	p, ok := body[0].(dbus.ObjectPath)
	if !ok || !strings.HasPrefix(string(p), "/org/freedesktop/systemd1/job/") || !p.IsValid() || len(p) > 256 {
		return ErrBadReply
	}
	return nil
}

// userBusPath is the member's session bus, fixed from the uid (AGENT-LINUX-RUNTIME
// §11.4): the environment is never read.
func userBusPath(uid uint32) string {
	return "/run/user/" + strconv.FormatUint(uint64(uid), 10) + "/bus"
}

// userBusAddress is the member's bus address; a seam of the tests.
var userBusAddress = func(uid uint32) string { return "unix:path=" + userBusPath(uid) }

// OpenUserSystemd connects to the member's own service manager through the
// member's bus, as the member (the hop).
func OpenUserSystemd(ctx context.Context, uid uint32) (Systemd, error) {
	b, err := openBusAt(ctx, userBusAddress(uid), false)
	if err != nil {
		return nil, err
	}
	return &sdClient{b}, nil
}

// Property constructors: the types systemd's transient units take.
func strProp(name, v string) Prop       { return Prop{name, dbus.MakeVariant(v)} }
func boolProp(name string, v bool) Prop { return Prop{name, dbus.MakeVariant(v)} }
func usecProp(name string, v uint64) Prop {
	return Prop{name, dbus.MakeVariant(v)}
}
func execProp(path string, argv ...string) Prop {
	return Prop{"ExecStart", dbus.MakeVariant([]ExecStart{{Path: path, Argv: argv}})}
}

// openBounded opens a connection that lives until the returned cancel is
// called, not until a deadline: godbus closes a connection when the context
// it was opened under ends, and the units must still be stopped after the
// hop's time has run out. Only the opening itself is bounded, by the
// parent's end (its deadline or its cancellation) and by bound, whichever
// comes first.
func openBounded[T any](parent context.Context, bound time.Duration, open func(ctx context.Context) (T, error)) (T, context.CancelFunc, error) {
	var zero T
	if err := parent.Err(); err != nil {
		return zero, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(bound, cancel)
	stop := context.AfterFunc(parent, cancel)
	v, err := open(ctx)
	// Past this point nothing but the caller's cancel ends the connection.
	stopped := timer.Stop()
	stop()
	if err == nil && (!stopped || ctx.Err() != nil || parent.Err() != nil) {
		err = context.DeadlineExceeded // ended as it was opened
	}
	if err != nil {
		cancel()
		if v2, ok := any(v).(interface{ Close() }); ok {
			v2.Close()
		}
		return zero, nil, err
	}
	return v, cancel, nil
}
