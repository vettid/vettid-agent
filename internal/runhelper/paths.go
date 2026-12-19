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

// ServiceUnitPath is pairing n's helper unit file, which exists once install
// has written it. It is the marker of an installed unit: the helper finds
// varlink.json absent only on a computer where install has not written it
// (chosen; not in the spec, AGENT-LINUX-CHECKER §8 says only that an absent
// file is to be "not checked" on an installed unit).
func ServiceUnitPath(n string) string { return path.Join(UnitDir, "vettid-runhelper-"+n+".service") }
