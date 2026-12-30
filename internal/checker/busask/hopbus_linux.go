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
	b, err := openBusAt(ctx, SystemBusAddress)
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
	var st UnitState
	if st.Active, err = c.b.getString(ctx, sdName, p, sdUnit, "ActiveState", dbus.FlagNoAutoStart); err != nil {
		return UnitState{}, vanishedUnit(err)
	}
	if st.Sub, err = c.b.getString(ctx, sdName, p, sdUnit, "SubState", dbus.FlagNoAutoStart); err != nil {
		return UnitState{}, vanishedUnit(err)
	}
	body, err := c.b.call(ctx, sdName, p, propsGet, dbus.FlagNoAutoStart, sdSvc, "MainPID")
	if err != nil {
		return UnitState{}, vanishedUnit(err)
	}
	if st.MainPID, err = decodeUint32Prop(body); err != nil {
		return UnitState{}, err
	}
	return st, nil
}

// vanishedUnit: a unit collected between the lookup and the read.
func vanishedUnit(err error) error {
	if isNoUnit(err) || errors.Is(vanished(err, ErrNoUnit), ErrNoUnit) {
		return ErrNoUnit
	}
	return err
}

func (c *sdClient) StartTransient(ctx context.Context, name string, props []Prop) error {
	body, err := c.b.call(ctx, sdName, sdPath, sdMgr+".StartTransientUnit", dbus.FlagNoAutoStart,
		name, "fail", props, []auxUnit{})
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

// OpenUserSystemd connects to the member's own service manager through the
// member's bus, as the member (the hop).
func OpenUserSystemd(ctx context.Context, uid uint32) (Systemd, error) {
	b, err := openBusAt(ctx, "unix:path="+userBusPath(uid))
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
// hop's time has run out. Only the opening itself is bounded.
func openBounded[T any](bound time.Duration, open func(ctx context.Context) (T, error)) (T, context.CancelFunc, error) {
	ctx, cancel := context.WithCancel(context.Background())
	timer := time.AfterFunc(bound, cancel)
	v, err := open(ctx)
	if !timer.Stop() && err == nil {
		err = context.DeadlineExceeded // the timer ended it as it was opened
	}
	if err != nil {
		cancel()
		var zero T
		return zero, nil, err
	}
	return v, cancel, nil
}
