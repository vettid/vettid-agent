//go:build windows

package channel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// RunConfigPath is pairing n's run configuration, beside its
// configuration file: %ProgramData%/VettID/agent/<n>.run.json. It holds
// the operator's run path and run variables (AGENT-PLAN §4.9, "The
// operator's flags"; AGENT-SEPARATE-ACCOUNT §3): only an administrator
// can change it, and only the service reads it, so the member's agent
// sees neither (a file of its own: chosen; not in the spec).
func RunConfigPath(n string) (string, error) {
	p, err := ConfigPath(n)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, ".json") + ".run.json", nil
}

// RunConfig is what the run configuration says: the folders a bare
// program name is also looked up in, after the fixed search path, and the
// variables every run is given. ReadRunConfig only reads it: the service
// checks it (run.CheckRunPaths, run.CheckRunVars) before it is used.
type RunConfig struct {
	RunPath []string `json:"run_path,omitempty"`
	RunEnv  []RunVar `json:"run_env,omitempty"`
	// Found says ReadRunConfig read the file: false when it is missing
	// (an install's read-back requires it).
	Found bool `json:"-"`
}

// RunVar is one run variable. Its value is a setting, not a secret
// (secrets come from the vault), but it is still never shown: printed or
// logged, a RunVar is its name alone.
type RunVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Format prints the name alone, for every verb.
func (v RunVar) Format(f fmt.State, _ rune) { fmt.Fprint(f, v.Name) }

// LogValue logs the name alone.
func (v RunVar) LogValue() slog.Value { return slog.StringValue(v.Name) }

// Names returns the run variables' names, in order.
func (c RunConfig) Names() []string {
	out := make([]string, len(c.RunEnv))
	for i, v := range c.RunEnv {
		out[i] = v.Name
	}
	return out
}

// ErrRunConfig is a run configuration that is there but is not one
// the service uses, or one that is missing where a missing file can't be
// trusted to be missing (its folders fail their check).
var ErrRunConfig = errors.New("the run configuration is refused")

// MaxRunConfig bounds the run configuration file: room for 32 variables
// of 4,096 bytes each, every byte escaped as JSON escapes it at most (six
// bytes), beside 16 run path folders of ordinary length. Install refuses,
// before it changes anything, a configuration whose file would be larger
// (MarshalRunConfig).
const MaxRunConfig = 1 << 20

// ReadRunConfig reads pairing n's run configuration through a handle
// that does not follow a link, and only if no one but an administrator
// can change it and no one but Administrators, SYSTEM and pairing n's
// service can read it. It must be one JSON object, with no field it does
// not know, so a mistyped name is not quietly ignored. A missing file is
// no run path and no variables (as an install from before it), but only
// once its folder is one only an administrator or the service can change:
// otherwise it could have been removed. Its errors
// never hold a value.
func ReadRunConfig(n string) (RunConfig, error) {
	path, err := RunConfigPath(n)
	if err != nil {
		return RunConfig{}, err
	}
	svc, err := windows.StringToSid(ServiceSID(ServiceName(n)))
	if err != nil {
		return RunConfig{}, fmt.Errorf("%w: the service's SID: %v", ErrRunConfig, err)
	}
	return readRunConfigAt(path, svc)
}

func readRunConfigAt(path string, svc *windows.SID) (RunConfig, error) {
	b, err := readAdminFile(path, MaxRunConfig, func(sd *windows.SECURITY_DESCRIPTOR) error {
		return onlyReaders(sd, svc)
	})
	if errors.Is(err, errFileMissing) {
		// Missing, so no run path and no variables, only if no one but an
		// administrator or the service could have removed it: its folder,
		// the shared agent folder, is checked as install made it.
		if err := adminOnlyFolder(filepath.Dir(path), svc); err != nil {
			return RunConfig{}, fmt.Errorf("%w: %s is missing, and its folder %v", ErrRunConfig, path, err)
		}
		return RunConfig{}, nil
	}
	if err != nil {
		return RunConfig{}, fmt.Errorf("%w: %s %v", ErrRunConfig, path, err)
	}
	c, err := parseRunConfig(b, path)
	c.Found = err == nil
	return c, err
}

// fileReadRights are the rights that read a file's content.
const fileReadRights = windows.FILE_READ_DATA | windows.GENERIC_READ | windows.GENERIC_ALL

// onlyReaders refuses a descriptor whose list lets anyone but
// Administrators, SYSTEM and svc read the file: an allow entry, applying
// to the file itself, with a right that reads its content. Deny entries
// only take rights away; an entry of another type refuses the file.
func onlyReaders(sd *windows.SECURITY_DESCRIPTOR, svc *windows.SID) error {
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("has no access list that can be read")
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return errors.New("has an access list entry that can't be read")
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("has an access list entry of type %d", ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&fileReadRights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !(sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.Equals(svc)) {
			return fmt.Errorf("can be read by %s", sid)
		}
	}
	return nil
}

// folderChangeRights are the rights over a folder that would let their
// holder add, remove or replace what is in it, or change its access.
const folderChangeRights = configChangeRights | fileDeleteChild

// fileDeleteChild is FILE_DELETE_CHILD, which x/sys/windows does not name.
const fileDeleteChild = 0x40

// adminOnlyFolder checks the folder at path, opened without following a
// link: a plain folder that no one but Administrators, SYSTEM,
// TrustedInstaller and svc (which makes its state folder there) can
// change, owned by one of those.
func adminOnlyFolder(path string, svc *windows.SID) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("is not a valid path")
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fmt.Errorf("can't be opened: %v", err)
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("can't be read: %v", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("is a link or not a folder")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("its access can't be read: %v", err)
	}
	if err := admincheck.AdminOnlyAllowing(sd, folderChangeRights, func(s *windows.SID) bool { return s.Equals(svc) }); err != nil {
		return fmt.Errorf("is not one only an administrator can change: %v", err)
	}
	return nil
}

// parseRunConfig decodes b: one JSON object and nothing after it. A
// decoding error can quote what it read, so it is replaced by a fixed
// text.
func parseRunConfig(b []byte, path string) (RunConfig, error) {
	refused := fmt.Errorf("%w: %s is not valid JSON of its form", ErrRunConfig, path)
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return RunConfig{}, refused
	}
	var c RunConfig
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return RunConfig{}, refused
	}
	if _, err := d.Token(); err != io.EOF {
		return RunConfig{}, refused
	}
	return c, nil
}

// MarshalRunConfig is the file's content for c; a content over
// MaxRunConfig is refused, so install never writes a file the service
// would refuse.
func MarshalRunConfig(c RunConfig) ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxRunConfig {
		return nil, fmt.Errorf("the run configuration would be %d bytes, more than %d", len(b), MaxRunConfig)
	}
	return b, nil
}
