//go:build linux

package channel

// The connector service's configuration on Linux (AGENT-LINUX-RUNTIME §2,
// "Configuration"): /etc/vettid-agent/<n>/service.json, owned by root and
// the connector's group, mode 0640, in a folder owned by root. It holds
// the member's uid, the uids of the three accounts, the --run-path
// folders, the --run-env values and whether --no-tpm was given; a value
// may be private, which is why the member can't read the file. The stub
// reads none of it (§10); the service reads it at each start.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/run"
)

// ConfigRoot is the folder of the pairings' configuration folders, owned
// by root.
const ConfigRoot = "/etc/vettid-agent"

// What the configuration file can hold at most, as JSON text with every
// byte of a value or a path escaped as \u00XX (six bytes for one), which
// fixes maxConfig. Each name is at most 64 bytes (internal/run's rule).
const (
	maxConfigEscape  = 6    // bytes of JSON text for one byte at worst
	maxConfigName    = 64   // a run_env name, internal/run's limit
	maxConfigPathLen = 4096 // a run_path entry (PATH_MAX; chosen; not in the spec)
	// One run_env member: "NAME":"VALUE", with its quotes, colon and comma.
	maxConfigEnvMember = maxConfigName + run.MaxEnvValueLen*maxConfigEscape + 6
	// One run_path entry: "PATH", with its quotes and comma.
	maxConfigPathMember = maxConfigPathLen*maxConfigEscape + 3
	// The other keys and the object's punctuation, and room for the white
	// space of a file written by hand.
	maxConfigRest = 16 << 10
	// maxConfig bounds the configuration file: 32 run_env values of 4,096
	// bytes and 16 run_path entries, each escaped at worst, and the rest.
	maxConfig = run.MaxRunEnvNames*maxConfigEnvMember + run.MaxRunPathDirs*maxConfigPathMember + maxConfigRest
)

// maxConfigRunPaths bounds --run-path as internal/run's startup check
// does (MaxRunPathDirs); the run's own checks judge each entry.
const maxConfigRunPaths = run.MaxRunPathDirs

// minIdleStopSeconds is the least idle_stop_seconds.
const minIdleStopSeconds = 30

// ConfigDir is pairing n's configuration folder.
func ConfigDir(n string) string { return filepath.Join(ConfigRoot, n) }

// ConfigPath is pairing n's configuration file.
func ConfigPath(n string) (string, error) {
	if !ValidName(n) {
		return "", fmt.Errorf("%q is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit", n)
	}
	return filepath.Join(ConfigDir(n), "service.json"), nil
}

// ServiceConfig is what the connector service reads from its pairing's
// configuration file. Only root can change the file.
type ServiceConfig struct {
	// MemberUID is the member's uid: only that user's processes may use
	// the channel's tools.
	MemberUID uint32 `json:"member_uid"`
	// ConnectorUID is the connector's account's uid, the service's own.
	ConnectorUID uint32 `json:"connector_uid"`
	// RunnerUIDs are the two runner accounts' uids, slot 1 then slot 2.
	RunnerUIDs []uint32 `json:"runner_uids"`
	// RunPath is the operator's --run-path folders.
	RunPath []string `json:"run_path,omitempty"`
	// RunEnv is the operator's --run-env variables, name to value
	// (AGENT-LINUX-RUNTIME §2: the configuration holds the values). The
	// names are checked as internal/run checks --run-env names. Values
	// are never logged.
	RunEnv map[string]string `json:"run_env,omitempty"`
	// NoTPM: install was given --no-tpm (AGENT-LINUX-RUNTIME §5).
	NoTPM bool `json:"no_tpm,omitempty"`
	// AccessMinutes is the access session asked for (1 to 1440; 0 means
	// 60, as mcp's --access-minutes) (chosen; not in the spec: as the
	// Windows configuration's).
	AccessMinutes int `json:"access_minutes,omitempty"`
	// IdleStopSeconds is how long the service runs once nothing holds it
	// (30 to 86400; 0 means the service's default) (chosen; not in the
	// spec). The floor keeps a stub's reconnects, each of which may start
	// the service again, under systemd's limit of 3 starts in 60 seconds.
	IdleStopSeconds int `json:"idle_stop_seconds,omitempty"`
}

// configWant is what the file and its folders must be: the owner of the
// file (root) and its group (the connector's), and the owner of the
// folder holding it. With walk, every folder above it, up to /, must be
// owned by root with no group or other write; tests turn that off for a
// folder of their own.
type configWant struct {
	fileUID, fileGID, dirUID uint32
	walk                     bool
}

// ReadServiceConfig reads pairing n's configuration file as the service
// (AGENT-LINUX-RUNTIME §2, §4): a regular file, not a link, owned by root
// with the connector's group and no mode beyond 0640, in a folder owned
// by root with no group or other write, and every folder above it too.
// Nothing in a refusal's text names a value.
func ReadServiceConfig(n string) (ServiceConfig, error) {
	path, err := ConfigPath(n)
	if err != nil {
		return ServiceConfig{}, err
	}
	g, err := user.LookupGroup(ConnectorUser(n))
	if err != nil {
		return ServiceConfig{}, fmt.Errorf("the connector's group: %w", err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return ServiceConfig{}, fmt.Errorf("the connector's group: %w", err)
	}
	return readServiceConfigAt(path, configWant{fileUID: 0, fileGID: uint32(gid), dirUID: 0, walk: true})
}

func readServiceConfigAt(path string, want configWant) (ServiceConfig, error) {
	b, err := readRootFileAt(path, want, true, 0o640, maxConfig)
	if err != nil {
		return ServiceConfig{}, err
	}
	return decodeServiceConfig(b, path)
}

// DecodeServiceConfig reads the text of a configuration file as the service
// does (strict keys, no unknown field, nothing after the object, the
// values checked), for install to check what it is about to write. Nothing
// in a refusal's text names a value.
func DecodeServiceConfig(b []byte) (ServiceConfig, error) {
	if len(b) > maxConfig {
		return ServiceConfig{}, errors.New("the configuration is too large")
	}
	return decodeServiceConfig(b, "service.json")
}

func decodeServiceConfig(b []byte, path string) (ServiceConfig, error) {
	var c ServiceConfig
	if err := strictKeys(b); err != nil {
		return ServiceConfig{}, fmt.Errorf("%s is not valid configuration", path)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return ServiceConfig{}, fmt.Errorf("%s is not valid configuration", path)
	}
	// Nothing but white space follows the object.
	if _, err := dec.Token(); err != io.EOF {
		return ServiceConfig{}, fmt.Errorf("%s is not valid configuration", path)
	}
	return checkServiceConfig(c, path)
}

// ReadRootFile reads a file of root's in a pairing's configuration folder
// as service.json is read, except that it is not tied to the connector's
// group: a regular file, not a link, owned by root with no mode bit
// outside maxMode, in a folder owned by root with no group or other write,
// and every folder above it too; at most max bytes. A file that is not
// there is an error for which errors.Is(err, os.ErrNotExist) holds, and no
// other error does (AGENT-LINUX-CHECKER §8 for varlink.json).
func ReadRootFile(path string, maxMode uint32, max int) ([]byte, error) {
	return readRootFileAt(path, configWant{walk: true}, false, maxMode, max)
}

// ReadRootFileAs is ReadRootFile with the owner of the file and of its
// folder given (ReadRootFile's is root), and with walk false only the
// file's own folder looked at: the readers of root's files call it with
// root and walk true, and tests with their own account and walk false.
func ReadRootFileAs(path string, uid uint32, walk bool, maxMode uint32, max int) ([]byte, error) {
	return readRootFileAt(path, configWant{fileUID: uid, dirUID: uid, walk: walk}, false, maxMode, max)
}

// readRootFileAt is the reading of a configuration file: the file and its
// folders judged as want says (with the group too when checkGID), the
// mode within maxMode, at most max bytes.
func readRootFileAt(path string, want configWant, checkGID bool, maxMode uint32, max int) ([]byte, error) {
	bad := func(why string, a ...any) error {
		return fmt.Errorf("%s %s", path, fmt.Sprintf(why, a...))
	}
	if !cleanAbs(path) {
		return nil, bad("is not an absolute, clean path")
	}
	// O_NOFOLLOW: a link is refused; O_NONBLOCK: a FIFO does not hold
	// the open (it is then refused as not a regular file).
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, fmt.Errorf("%s can't be opened: %w", path, os.ErrNotExist)
		}
		return nil, bad("can't be opened: %v", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	// Everything is judged on the opened file, not on its name.
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, bad("can't be read: %v", err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, bad("is not a regular file")
	case st.Uid != want.fileUID:
		return nil, bad("is not owned by root")
	case checkGID && st.Gid != want.fileGID:
		return nil, bad("is not in the connector's group")
	case st.Mode&0o7777&^maxMode != 0:
		return nil, bad("has a mode beyond %04o", maxMode)
	}
	if err := checkConfigFolders(filepath.Dir(path), want); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, bad("can't be read: %v", err)
	}
	if len(b) > max {
		return nil, bad("is too large")
	}
	return b, nil
}

// configKeys are the names the file may hold, exactly (Go's decoder
// would match "Member_UID" to "member_uid" and keep the last of two
// equal keys).
var configKeys = []string{"member_uid", "connector_uid", "runner_uids", "run_path", "run_env", "no_tpm", "access_minutes", "idle_stop_seconds"}

// strictKeys refuses a configuration whose top-level object has a key
// that is not one of configKeys exactly, or one twice, and a run_env
// with a name twice.
func strictKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	keys, raws, err := objectKeys(dec)
	if err != nil {
		return err
	}
	for i, k := range keys {
		if !slices.Contains(configKeys, k) {
			return fmt.Errorf("key %q", k)
		}
		if k == "run_env" {
			if _, _, err := objectKeys(json.NewDecoder(bytes.NewReader(raws[i]))); err != nil {
				return err
			}
		}
	}
	return nil
}

// objectKeys reads one JSON object from dec, returning its keys in order
// and each value's raw text, and refuses a repeated key (exactly equal).
func objectKeys(dec *json.Decoder) (keys []string, raws []json.RawMessage, err error) {
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, errors.New("not an object")
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		k, ok := t.(string)
		if !ok || slices.Contains(keys, k) {
			return nil, nil, errors.New("a repeated or bad key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, nil, err
		}
		keys, raws = append(keys, k), append(raws, raw)
	}
	if _, err := dec.Token(); err != nil {
		return nil, nil, err
	}
	return keys, raws, nil
}

// CheckRootFolders checks that dir and every folder above it up to / is a
// folder, not a link, owned by root with no group or other write.
func CheckRootFolders(dir string) error {
	return checkConfigFolders(dir, configWant{walk: true})
}

// checkConfigFolders checks dir (owner want.dirUID) and, with want.walk,
// every folder above it: a folder, not a link, owned by root, with no
// group or other write, so no other account can swap the file.
func checkConfigFolders(dir string, want configWant) error {
	uid := want.dirUID
	for {
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil {
			return fmt.Errorf("%s can't be read: %v", dir, err)
		}
		switch {
		case st.Mode&unix.S_IFMT != unix.S_IFDIR:
			return fmt.Errorf("%s is not a folder", dir)
		case st.Uid != uid:
			return fmt.Errorf("%s is not owned by root", dir)
		case st.Mode&0o022 != 0:
			return fmt.Errorf("%s can be changed by other accounts", dir)
		}
		if !want.walk || dir == "/" {
			return nil
		}
		dir, uid = filepath.Dir(dir), 0
	}
}

// checkServiceConfig checks what the service needs of the values.
func checkServiceConfig(c ServiceConfig, path string) (ServiceConfig, error) {
	bad := func(why string) (ServiceConfig, error) {
		return ServiceConfig{}, fmt.Errorf("%s: %s", path, why)
	}
	switch c.MemberUID {
	case 0:
		return bad(`"member_uid" is missing or root's`)
	case nobodyUID:
		return bad(`"member_uid" is the overflow uid 65534`)
	}
	if c.ConnectorUID == 0 {
		return bad(`"connector_uid" is missing or root's`)
	}
	if len(c.RunnerUIDs) != 2 || c.RunnerUIDs[0] == 0 || c.RunnerUIDs[1] == 0 {
		return bad(`"runner_uids" must be two uids other than root's`)
	}
	if len(c.RunPath) > maxConfigRunPaths {
		return bad(`"run_path" has too many folders`)
	}
	for _, p := range c.RunPath {
		if !cleanAbs(p) || len(p) > maxConfigPathLen {
			return bad(`"run_path" holds a path that is not absolute and clean, or is too long`)
		}
	}
	names := make([]string, 0, len(c.RunEnv))
	for k, v := range c.RunEnv {
		names = append(names, k)
		if len(v) > run.MaxEnvValueLen || strings.IndexByte(v, 0) >= 0 {
			return bad(`"run_env" holds a value that is too long or holds a NUL`)
		}
	}
	if run.CheckRunEnv(names) != nil {
		return bad(`"run_env" has too many names, or a name that is not allowed`)
	}
	switch {
	case c.AccessMinutes == 0:
		c.AccessMinutes = 60
	case c.AccessMinutes < 1 || c.AccessMinutes > 1440:
		return bad(`"access_minutes" must be 1 to 1440`)
	}
	if c.IdleStopSeconds != 0 && (c.IdleStopSeconds < minIdleStopSeconds || c.IdleStopSeconds > 86400) {
		return bad(`"idle_stop_seconds" must be 30 to 86400`)
	}
	return c, nil
}
