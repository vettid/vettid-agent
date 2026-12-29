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
// and are never judged: the journal's three (dev-log, socket, stdout) and
// notify. Runs log through them.
var SystemdSockets = []string{
	"/run/systemd/journal/dev-log",
	"/run/systemd/journal/socket",
	"/run/systemd/journal/stdout",
	"/run/systemd/notify",
}

// ResolveDir is the resolver's folder under /run/systemd. The unit does not
// bind it, but the files in SystemdBound and the sockets in it that install
// kept (HelperOptions.KeptSockets).
const ResolveDir = "/run/systemd/resolve"

// SystemdBound are what the helper's unit always binds back, read only, into
// the empty tmpfs it puts over /run/systemd (AGENT-LINUX-RUNTIME §6): the
// four sockets above and the resolver's two files, which the libc resolver
// reads (/etc/resolv.conf links to the second). Everything else under
// /run/systemd is not there for the helper and the runs, so no list names it.
// What is bound is each file or socket by itself, not a folder: a socket that
// is not bound needs no hiding, and the unit can't hide one in a folder it
// binds when SELinux does not let the manager mount over it (it refuses it for
// the journal's Varlink socket, labeled syslogd_var_run_t, on every system
// measured, and for the resolver's on AlmaLinux 10: an AVC on mounton, and the
// unit fails with 226) (chosen; not in the spec).
var SystemdBound = append(slices.Clone(SystemdSockets), ResolveDir+"/stub-resolv.conf", ResolveDir+"/resolv.conf")

// UnderResolve says whether p is under the resolver's folder, the one place
// under /run/systemd whose sockets are judged: install keeps the ones that
// serve only the allowed interfaces (bound back) and leaves the others out.
func UnderResolve(p string) bool { return underResolve("/run/systemd", p) }

// underResolve is UnderResolve for the folder dir that is judged (the folder's
// name below it is the same).
func underResolve(dir, p string) bool {
	return strings.HasPrefix(p, dir+strings.TrimPrefix(ResolveDir, "/run/systemd")+"/")
}
