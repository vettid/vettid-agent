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
