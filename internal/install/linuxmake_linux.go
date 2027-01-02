//go:build linux

package install

// What `vettid-agent install` makes on Linux once the person has agreed
// (AGENT-PLAN A5.6; AGENT-LINUX-RUNTIME §2): the accounts, the configuration
// folder with the pairing's lock and service.json, the state folder, the run
// root's mount point and the program. Part 2 of the installer; the units come
// later. It is built only into the tagged test build of the command, since
// nothing yet removes what it makes. Everything goes through Maker, so tests
// give a fake; if any step fails, what this run made is taken away in the
// reverse order, and what was there before is left alone.
//
// The texts are the owner's to review; those marked "(chosen; not in the
// spec)" are not in a specification.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// The folders and modes of AGENT-LINUX-RUNTIME §2.
const (
	// stateRoot holds each pairing's state folder.
	stateRoot = "/var/lib/vettid-agent"
	// programParent is the folder above the program's own, /usr/local/libexec.
	programParent = "/usr/local/libexec"
)

// The texts of the making (chosen; not in the spec).
const (
	// stepLock is the step of the lock that keeps installs apart (chosen;
	// not in the spec).
	stepLock       = "take the lock that keeps two installs apart"
	textMakeFailed = "The connector could not %s (%s). What it had made was taken away again, and nothing was installed."
	textMakeLeft   = "The connector could not %s (%s), and could not take away all it had made: %s. Take these away by hand, as an administrator, before running this again."
)

// FolderSpec is a folder install needs: Path, with the owner, group and
// mode it is to have. A Shared folder belongs to every pairing (the
// configuration's and the state's folder, the run root's, the program's):
// one that is there already stays as it is if it is the owner's, has at
// least Mode's bits and no group or other write. Any other is made with
// the owner, group and mode given, and one that is there already must
// have them exactly.
type FolderSpec struct {
	Path               string
	Owner, Group, Mode uint32
	Shared             bool
}

// Maker is what install makes on the computer. Each Make method makes its one
// thing after checking every folder above it (a folder of root's with no
// group or other write), sets the owner and mode on the descriptor, and
// takes away what it made if it fails half way; each Remove method undoes
// its Make method. LinuxSystem's own methods are the reads.
type Maker interface {
	// LockInstall takes the one lock every install and every undo of an
	// install holds, for all pairings, without waiting: it is an error if
	// another install holds it. The returned function releases it.
	LockInstall() (release func() error, err error)
	// CheckTools says whether the programs that make accounts are there.
	CheckTools() error
	// AddGroup makes the system group name and returns its gid.
	AddGroup(name string) (gid uint32, err error)
	// AddUser makes the system user name with a group of its own, the
	// shell /usr/sbin/nologin, the home /nonexistent and no password
	// (AGENT-LINUX-RUNTIME §2).
	AddUser(name string) (uid, gid uint32, err error)
	// AddToGroup adds the existing user to the group.
	AddToGroup(user, group string) error
	RemoveFromGroup(user, group string) error
	// RemoveUser removes the user and its group of the same name.
	RemoveUser(name string) error
	RemoveGroup(name string) error
	// MakeFolder makes the folder, or checks the one that is there (made is
	// false then and nothing is changed).
	MakeFolder(f FolderSpec) (made bool, err error)
	// RemoveFolder removes an empty folder.
	RemoveFolder(p string) error
	// MakeLock makes the pairing's lock file in its configuration folder dir
	// (root, 0600, one link, not a link), or checks and, if only its mode
	// is wrong, repairs the one that is there (made is false then). The folder
	// may be new or already there.
	MakeLock(dir string) (made bool, err error)
	// RemoveLock removes the pairing's lock file in dir, if it is not held:
	// the lock is taken without waiting before the file is unlinked, and a
	// lock that another process holds is left, and named in a LeftError.
	// A lock that is not there is done.
	RemoveLock(dir string) error
	// MakeFile makes a new file: it is an error if it is there. The file is
	// written under another name beside it and put in place without
	// replacing anything.
	MakeFile(p string, data []byte, owner, group, mode uint32) error
	// CopyProgram copies this program to dst (root, 0755), unless the same
	// program is there already (made is false); a different one is an error.
	CopyProgram(dst string) (made bool, err error)
	RemoveFile(p string) error
	// CheckApart is the accounts check (AGENT-LINUX-RUNTIME §2, "The
	// accounts kept apart") against the computer's account files.
	CheckApart(n string, cfg channel.ServiceConfig, own uint32) error
}

// LeftError is an error of a Make or Remove method that, besides failing, could
// not take away all it had made itself: Left names what is left, as
// MakeError.Left does.
type LeftError struct {
	Err  error
	Left []string
}

func (e *LeftError) Error() string { return e.Err.Error() }
func (e *LeftError) Unwrap() error { return e.Err }

// LinuxMade is what a finished make left, for the parts that come after it.
type LinuxMade struct {
	Config channel.ServiceConfig
	// MemberGroupGID is the gid of vettid-m-<h>.
	MemberGroupGID uint32
	ConnectorGID   uint32
	ConfigDir      string
	StateDir       string
	RunRoot        string
}

// MakeError is a step that failed. Left names what the run made and could not
// take away again.
type MakeError struct {
	Step string
	Err  error
	Left []string
}

func (e *MakeError) Error() string { return e.Step + ": " + e.Err.Error() }
func (e *MakeError) Unwrap() error { return e.Err }

// MakeRefusal is the text for an error of MakeLinux.
func MakeRefusal(err error) string {
	var me *MakeError
	if !errors.As(err, &me) {
		return fmt.Sprintf(textMakeFailed, "install", esc(err.Error()))
	}
	if len(me.Left) == 0 {
		return fmt.Sprintf(textMakeFailed, me.Step, esc(me.Err.Error()))
	}
	return fmt.Sprintf(textMakeLeft, me.Step, esc(me.Err.Error()), esc(strings.Join(me.Left, ", ")))
}

// membershipName names a user's place in a group, for what could not be taken
// away.
func membershipName(user, group string) string { return esc(user) + " in " + group }

// MakeLinux makes what a confirmed plan needs, in this order: the accounts
// (the connector's, the two runners', the member group and the member in
// it), the configuration folder, the pairing's lock, service.json, the state
// folder, the run root's mount point and the program (the order is chosen; not
// in the spec). If a step fails, every step before it is undone in the
// reverse order, and the error says what could not be.
//
// The whole run, its undo included, holds the lock that keeps two installs
// apart (chosen; not in the spec), and holds SIGINT, SIGTERM and SIGHUP back
// (chosen; not in the spec): a run that is ended half way would leave the
// accounts and folders it had made, which nothing yet takes away.
func MakeLinux(plan *LinuxPlan, mk Maker) (*LinuxMade, error) {
	if plan == nil || plan.Options.Upgrade || plan.MemberName == "" || plan.MemberUID == 0 {
		return nil, errors.New("not a plan of a confirmed install")
	}
	held := make(chan os.Signal, 1)
	signal.Notify(held, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(held)
	release, err := mk.LockInstall()
	if err != nil {
		return nil, &MakeError{Step: stepLock, Err: err}
	}
	defer release()
	o := plan.Options
	n := o.Name
	var undo []struct {
		what string
		f    func() error
	}
	// connectorOwns is set when something that belongs to the connector's
	// account or its group (its state folder, service.json) could not be
	// taken away: the account and its group are then kept, so that the
	// next account is not given their numbers and with them the files.
	connectorOwns := false
	// memberWhat names the member's place in the group, and groupGone is set
	// when the group was taken away: the membership went with it, whatever
	// the tool that takes a member out said.
	memberWhat, groupGone := "", false
	rollback := func(step string, cause error) error {
		me := &MakeError{Step: step, Err: cause}
		var le *LeftError
		if errors.As(cause, &le) {
			me.Left = append(me.Left, le.Left...)
		}
		for i := len(undo) - 1; i >= 0; i-- {
			err := undo[i].f()
			switch {
			case err == nil:
			case errors.As(err, &le):
				me.Left = append(me.Left, le.Left...)
			default:
				me.Left = append(me.Left, undo[i].what)
			}
		}
		if groupGone {
			me.Left = slices.DeleteFunc(me.Left, func(s string) bool { return s == memberWhat })
		}
		return me
	}
	onUndo := func(what string, f func() error) {
		undo = append(undo, struct {
			what string
			f    func() error
		}{what, f})
	}
	if err := mk.CheckTools(); err != nil {
		return nil, rollback("find the programs that make accounts", err)
	}

	// The accounts.
	cName := channel.ConnectorUser(n)
	cuid, cgid, err := mk.AddUser(cName)
	if err != nil {
		return nil, rollback("make the account "+cName, err)
	}
	onUndo(cName, func() error {
		if connectorOwns {
			return &LeftError{Err: errors.New("files of the account are left"), Left: []string{"the account " + cName, "its group " + cName}}
		}
		return mk.RemoveUser(cName)
	})
	var runners [2]uint32
	for slot := 1; slot <= 2; slot++ {
		rName := channel.RunnerUser(n, slot)
		uid, _, err := mk.AddUser(rName)
		if err != nil {
			return nil, rollback("make the account "+rName, err)
		}
		onUndo(rName, func() error { return mk.RemoveUser(rName) })
		runners[slot-1] = uid
	}
	mName := channel.MemberGroup(n)
	mgid, err := mk.AddGroup(mName)
	if err != nil {
		return nil, rollback("make the group "+mName, err)
	}
	onUndo(mName, func() error {
		err := mk.RemoveGroup(mName)
		groupGone = err == nil
		return err
	})
	if err := mk.AddToGroup(plan.MemberName, mName); err != nil {
		memberWhat = membershipName(plan.MemberName, mName)
		return nil, rollback("add "+esc(plan.MemberName)+" to the group "+mName, err)
	}
	memberWhat = membershipName(plan.MemberName, mName)
	onUndo(memberWhat, func() error { return mk.RemoveFromGroup(plan.MemberName, mName) })

	// The configuration: the folder, the lock (first, so that the folder
	// never stands without it), service.json.
	cfg := channel.ServiceConfig{
		MemberUID:    plan.MemberUID,
		ConnectorUID: cuid,
		RunnerUIDs:   runners[:],
		RunPath:      plan.RunPath,
		RunEnv:       plan.RunEnv,
		NoTPM:        o.NoTPM,
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		return nil, rollback("write the configuration", err)
	}
	body = append(body, '\n')
	// What is written is what the service will accept.
	if _, err := channel.DecodeServiceConfig(body); err != nil {
		return nil, rollback("write the configuration", err)
	}
	folder := func(f FolderSpec) error {
		made, err := mk.MakeFolder(f)
		if err != nil {
			var le *LeftError
			if errors.As(err, &le) && (f.Owner == cuid || f.Group == cgid) {
				connectorOwns = true
			}
			return rollback("make the folder "+f.Path, err)
		}
		if made {
			onUndo(f.Path, func() error {
				err := mk.RemoveFolder(f.Path)
				if err != nil && (f.Owner == cuid || f.Group == cgid) {
					connectorOwns = true
				}
				return err
			})
		}
		return nil
	}
	cfgDir := channel.ConfigDir(n)
	for _, f := range []FolderSpec{
		{Path: channel.ConfigRoot, Mode: 0o755, Shared: true},
		{Path: cfgDir, Mode: 0o755},
	} {
		if err := folder(f); err != nil {
			return nil, err
		}
	}
	lock := path.Join(cfgDir, "lock")
	made, err := mk.MakeLock(cfgDir)
	if err != nil {
		return nil, rollback("make the lock file "+lock, err)
	}
	if made {
		onUndo(lock, func() error { return mk.RemoveLock(cfgDir) })
	}
	cfgFile := path.Join(cfgDir, "service.json")
	if err := mk.MakeFile(cfgFile, body, 0, cgid, 0o640); err != nil {
		var le *LeftError
		if errors.As(err, &le) {
			connectorOwns = true
		}
		return nil, rollback("write "+cfgFile, err)
	}
	onUndo(cfgFile, func() error {
		err := mk.RemoveFile(cfgFile)
		if err != nil {
			connectorOwns = true
		}
		return err
	})

	// The state folder and the run root's mount point.
	stateDir := path.Join(stateRoot, n)
	runRoot := runhelper.RunRootPath(n)
	for _, f := range []FolderSpec{
		{Path: stateRoot, Mode: 0o755, Shared: true},
		{Path: stateDir, Owner: cuid, Group: cgid, Mode: 0o700},
		{Path: runhelper.RunRootBase, Mode: 0o711, Shared: true},
		{Path: runRoot, Mode: 0o711},
		{Path: programParent, Mode: 0o755, Shared: true},
		{Path: path.Dir(ProgramPath), Mode: 0o755, Shared: true},
	} {
		if err := folder(f); err != nil {
			return nil, err
		}
	}
	made, err = mk.CopyProgram(ProgramPath)
	if err != nil {
		return nil, rollback("copy the program to "+ProgramPath, err)
	}
	if made {
		onUndo(ProgramPath, func() error { return mk.RemoveFile(ProgramPath) })
	}
	if err := mk.CheckApart(n, cfg, cuid); err != nil {
		return nil, rollback("check that the accounts are kept apart", err)
	}
	return &LinuxMade{Config: cfg, MemberGroupGID: mgid, ConnectorGID: cgid, ConfigDir: cfgDir, StateDir: stateDir, RunRoot: runRoot}, nil
}

// EnsureLock makes pairing n's lock file as install does, in its
// configuration folder whether that is new or was there already (the folder
// must be root's, as every one above it). It returns whether the file was made.
func EnsureLock(mk Maker, n string) (made bool, err error) {
	if !channel.ValidName(n) {
		return false, errors.New("not a pairing's name")
	}
	return mk.MakeLock(channel.ConfigDir(n))
}
