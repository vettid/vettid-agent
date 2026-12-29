package runhelper

// The paths are Linux paths on every build (the unit tests run on Windows too),
// so they are joined with path, never filepath.
import "path"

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
