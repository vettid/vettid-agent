package runhelper

// The paths are Linux paths on every build (the unit tests run on Windows too),
// so they are joined with path, never filepath.
import (
	"path"
	"slices"
	"strings"
)

// SocketDir is the folder of the helpers' sockets (root, 0755).
const SocketDir = "/run/vettid-runhelper"

// SocketPath is pairing n's helper socket, root:vettid-c-<h>, 0660
// (AGENT-LINUX-RUNTIME §2).
func SocketPath(n string) string { return path.Join(SocketDir, n+".sock") }

// RunRootBase is the folder of the run roots (root, 0711).
const RunRootBase = "/var/lib/vettid-agent-run"

// RunRootPath is pairing n's run root: the mount point of a tmpfs in the
// helper's namespace only (§2, §6).
func RunRootPath(n string) string { return path.Join(RunRootBase, n) }

// UnitDir is where install writes the helper's unit (AGENT-LINUX-RUNTIME §6).
const UnitDir = "/etc/systemd/system"

// ViewDir is pairing n's view folder: a RuntimeDirectory= of the helper's unit
// (root, 0700), made by systemd when the helper starts and removed when it
// stops. One folder for each pairing, so that units of several pairings
// never share or remove each other's (chosen; not in the spec).
func ViewDir(n string) string { return path.Join("/run", "vettid-runhelper-"+n+"-view") }

// ViewUserdb is where the unit binds /run/systemd/userdb, read only, into the
// view. The unit hides /run/systemd, and this is the only way the helper reads
// the folder: ViewDir is root's and 0700, so the runs it starts (other
// accounts') can't enter it. The helper's scan of the group sources is given
// this folder (checker.ReadGroupSources), and refuses when it is not whole.
func ViewUserdb(n string) string { return path.Join(ViewDir(n), "userdb") }

// SystemdSockets are the four sockets under /run/systemd that are not Varlink
// and are never judged when install walks the folder: the journal's three
// (JournalSockets) and notify (PID 1's notification socket).
var SystemdSockets = append(slices.Clone(JournalSockets), "/run/systemd/notify")

// JournalSockets are the three sockets of journald that the unit binds back,
// each for a client that runs have (chosen; not in the spec):
//   - dev-log: syslog(3), openlog and logger(1), the way a program that
//     logs by the C library or a shell script does; /dev/log links to it;
//   - socket: the native protocol, sd_journal_print, sd_journal_send and
//     the programs that link libsystemd;
//   - stdout: the stream protocol, systemd-cat and sd_journal_stream_fd,
//     which a program uses to give the journal its standard output.
//
// A run's own output goes to the pipe the connector gave it, not to these.
var JournalSockets = []string{
	"/run/systemd/journal/dev-log",
	"/run/systemd/journal/socket",
	"/run/systemd/journal/stdout",
}

// ResolveDir is the resolver's folder under /run/systemd. In the helper's unit
// it is the copy folder (CopyDir), shown read only, and not resolved's own:
// the sockets in it that install kept (HelperOptions.KeptSockets) are bound
// onto it by themselves.
const ResolveDir = "/run/systemd/resolve"

// ResolverFileNames are the two files of the resolver's folder that the libc
// resolver reads (/etc/resolv.conf links to one of them): the helper copies
// them from the view (ViewResolve) into the copy folder before each run start
// (ResolverCopy).
var ResolverFileNames = []string{"stub-resolv.conf", "resolv.conf"}

// ViewResolve is where the unit binds resolved's own folder, read only, into
// the view (root's, 0700), beside the userdb folder. A folder bind shows the
// files resolved has written now, which a bind of a single file does not: it
// keeps the inode it had, and resolved replaces the files by a rename.
func ViewResolve(n string) string { return path.Join(ViewDir(n), "resolve") }

// CopyDir is pairing n's copy folder: a RuntimeDirectory= of the helper's unit
// (made by systemd root's and 0700, removed when the unit stops), bound read
// only at ResolveDir for the helper and the runs. The helper writes the
// copies of the two resolver files into it through this path, which the runs
// can read but, as it is root's and 0755, not write (chosen; not in the spec).
func CopyDir(n string) string { return path.Join("/run", "vettid-runhelper-"+n+"-copy") }

// JournalBound are what the helper's unit always binds back, read only, into
// the empty tmpfs it puts over /run/systemd (AGENT-LINUX-RUNTIME §6): the
// journal's three sockets. notify is not bound: the helper is Type=simple and
// the runs have no NOTIFY_SOCKET, so nothing of the helper's or a run's uses
// it. Everything else under /run/systemd is not there for the helper and the
// runs, so no list names it. What is bound is each socket by itself, not a
// folder: a socket that is not bound needs no hiding, and the unit can't hide
// one in a folder it binds when SELinux does not let the manager mount over it
// (it refuses it for the journal's Varlink socket, labeled syslogd_var_run_t,
// on every system measured, and for the resolver's on AlmaLinux 10: an AVC on
// mounton, and the unit fails with 226) (chosen; not in the spec).
var JournalBound = slices.Clone(JournalSockets)

// ResolverSocketPath says whether p is a name the unit may bind back from the
// resolver's folder: directly under it, and made only of the characters
// A-Z a-z 0-9 . _ - (not "." or ".."). Anything else is refused before the
// keep list and the unit are written: a colon in a name would be read as the
// separator of BindReadOnlyPaths= (source and destination).
func ResolverSocketPath(p string) bool {
	name, ok := strings.CutPrefix(p, ResolveDir+"/")
	if !ok || name == "" || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// underResolve says whether p is under the resolver's folder in dir (the
// folder judged), the one place under /run/systemd whose sockets are judged:
// install keeps the ones that serve only the allowed interfaces (bound back)
// and leaves the others out.
func underResolve(dir, p string) bool {
	return strings.HasPrefix(p, dir+strings.TrimPrefix(ResolveDir, "/run/systemd")+"/")
}
