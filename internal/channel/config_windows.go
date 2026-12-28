//go:build windows

package channel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// maxConfig bounds the configuration file.
const maxConfig = 64 << 10

// configChangeRights are the rights over the configuration file that
// would let their holder change it.
const configChangeRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER

// ConfigPath is pairing n's configuration file,
// %ProgramData%\VettID\agent\<n>.json. The folder comes from Windows'
// known folders, never from the ProgramData variable, which the agent
// could set in its own MCP configuration.
func ConfigPath(n string) (string, error) {
	if !ValidName(n) {
		return "", fmt.Errorf("%q is not a pairing's name: use 1 to 32 lowercase letters, digits or hyphens, starting with a letter or digit", n)
	}
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("the ProgramData folder: %w", err)
	}
	return filepath.Join(pd, "VettID", "agent", n+".json"), nil
}

// UpgradeHoldName names the upgrade's hold on runs, in the pairing's
// program folder (%ProgramFiles%\VettID\<n>, which only an administrator
// can change and the service reads): install --upgrade writes it before it
// changes anything, and removes it only once the new runner passwords are
// stored and the service's own checks passed. While it is there the
// service starts no run.
const UpgradeHoldName = "upgrading"

// ReadPipe returns pairing n's pipe name from its configuration file.
// The stub reads only the name: the pairing's other settings are the
// service's. The file must be one only an administrator can change
// (adminOnly), judged by its own security descriptor, whoever reads it:
// the member, or an elevated administrator running pair or forget. A
// missing file, a file that fails the check, and a name that isn't n's
// are ErrNoService: the stub answers as when the service doesn't run. A
// file this account may not open is ErrAccessDenied: install lets only
// the pairing's member, the service and elevated administrators read it,
// so this account isn't one that may use the pairing, and the service's
// state says nothing (chosen; not in the spec). The same answer reaches a
// member, or an elevated administrator, whose file's access list was
// damaged.
//
// Only the file is checked, not the folders above it. A member who made
// %ProgramData%\VettID before the install, or a junction there, could
// put another file in its place, but not one owned by Administrators or
// SYSTEM, which this refuses; and a name that leads elsewhere only
// reaches a pipe that Dial's owner check refuses. Either way the cost is
// a denial of service, not a disclosure. The installer makes the folders
// with an access list of their own (A5.5).
func ReadPipe(n string) (string, error) {
	path, err := ConfigPath(n)
	if err != nil {
		return "", err
	}
	return readPipeAt(path, n)
}

func readPipeAt(path, n string) (string, error) {
	c, err := readConfigAt(path, n)
	if errors.Is(err, errFileDenied) {
		return "", fmt.Errorf("%w: %s %v", ErrAccessDenied, path, errFileDenied)
	}
	if err != nil {
		return "", err
	}
	return c.Pipe, nil
}

// ServiceConfig is what the connector service reads from its pairing's
// configuration file (AGENT-SEPARATE-ACCOUNT §3 "The operator's flags",
// §4): the channel's name, the member it serves, and the access session
// it asks for. Only an administrator can change the file.
type ServiceConfig struct {
	Pipe string `json:"pipe"`
	// Member is the member's SID: only that user's processes may use the
	// channel's tools (§3 "Bound to one member user").
	Member string `json:"member"`
	// AccessMinutes is the access session asked for (1 to 1440; 0 means
	// 60, as mcp's --access-minutes).
	AccessMinutes int `json:"access_minutes,omitempty"`
	// IdleStopSeconds is how long the service runs once nothing holds it
	// (10 to 86400; 0 means the service's default).
	IdleStopSeconds int `json:"idle_stop_seconds,omitempty"`
}

// ReadServiceConfig reads pairing n's configuration file as the service:
// the same checks as ReadPipe, and a member SID that parses and is not a
// well-known account.
func ReadServiceConfig(n string) (ServiceConfig, error) {
	path, err := ConfigPath(n)
	if err != nil {
		return ServiceConfig{}, err
	}
	c, err := readConfigAt(path, n)
	if err != nil {
		return ServiceConfig{}, err
	}
	return checkServiceConfig(c, path)
}

// checkServiceConfig checks what the service needs beyond the pipe's
// name.
func checkServiceConfig(c ServiceConfig, path string) (ServiceConfig, error) {
	sid, err := windows.StringToSid(c.Member)
	// A local or domain account (S-1-5-21-…), or a Microsoft Entra ID
	// account (S-1-12-1-…).
	if err != nil || !(strings.HasPrefix(sid.String(), "S-1-5-21-") || strings.HasPrefix(sid.String(), "S-1-12-1-")) {
		return ServiceConfig{}, fmt.Errorf("%s: \"member\" is not a user account's SID", path)
	}
	c.Member = sid.String()
	switch {
	case c.AccessMinutes == 0:
		c.AccessMinutes = 60
	case c.AccessMinutes < 1 || c.AccessMinutes > 1440:
		return ServiceConfig{}, fmt.Errorf("%s: \"access_minutes\" must be 1 to 1440", path)
	}
	if c.IdleStopSeconds != 0 && (c.IdleStopSeconds < 10 || c.IdleStopSeconds > 86400) {
		return ServiceConfig{}, fmt.Errorf("%s: \"idle_stop_seconds\" must be 10 to 86400", path)
	}
	return c, nil
}

func readConfigAt(path, n string) (ServiceConfig, error) {
	var c ServiceConfig
	b, err := readAdminFile(path, maxConfig, nil)
	if err != nil {
		return c, fmt.Errorf("%w: %s %w", ErrNoService, path, err)
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%w: %s is not valid JSON", ErrNoService, path)
	}
	if !validPipe(n, c.Pipe) {
		return c, fmt.Errorf("%w: %s does not name this pairing's channel", ErrNoService, path)
	}
	return c, nil
}

// errFileMissing: readAdminFile's file is not there.
var errFileMissing = errors.New("does not exist")

// errFileDenied: readAdminFile's file is there, but its access list does
// not let this account read it.
var errFileDenied = errors.New("can't be opened by this account: Access is denied")

// folderOrLinkAt reports whether p's attributes can be read and show a
// folder or a link: CreateFile answers "access denied" for a folder too,
// which is not this account's refusal. Attributes that can't be read
// (reading them needs the right to list the folder above) count as a
// refusal, and so, for a moment, does a file whose delete is pending:
// refused either way, and rare (chosen; not in the spec).
func folderOrLinkAt(p *uint16) bool {
	a, err := windows.GetFileAttributes(p)
	return err == nil && a&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

// readAdminFile reads the file at path, at most max bytes, through a
// handle that does not follow a link: a link or a folder is refused, and
// so is a file that anyone but an administrator can change (adminOnly),
// or that extra (when not nil) refuses, given the file's descriptor. Its
// errors say why, to follow the path; a missing file is errFileMissing,
// and one this account may not open errFileDenied.
func readAdminFile(path string, max int, extra func(*windows.SECURITY_DESCRIPTOR) error) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errors.New("is not a valid path")
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, errFileMissing
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) && !folderOrLinkAt(p) {
			return nil, errFileDenied
		}
		return nil, fmt.Errorf("can't be opened: %v", err)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, fmt.Errorf("can't be read: %v", err)
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, errors.New("is a link or a folder")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("its access can't be read: %v", err)
	}
	if err := adminOnly(sd); err != nil {
		return nil, err
	}
	if extra != nil {
		if err := extra(sd); err != nil {
			return nil, err
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, fmt.Errorf("can't be read: %v", err)
	}
	if len(b) > max {
		return nil, errors.New("is too large")
	}
	return b, nil
}

// adminOnly reports whether an object of sd can be changed only by an
// administrator: its owner is Administrators or SYSTEM (stricter than the
// run rule, which also takes TrustedInstaller), and admincheck.AdminOnly
// with configChangeRights: no entry that applies to the object itself
// allows a right that changes it to anyone but Administrators, SYSTEM or
// TrustedInstaller; deny entries only take rights away; an entry of a
// type the check doesn't know refuses the file. It reads the descriptor
// only, not any token, so it gives the same answer to the member and to
// an elevated administrator.
func adminOnly(sd *windows.SECURITY_DESCRIPTOR) error {
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !(owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid)) {
		return errors.New("is not owned by Administrators or SYSTEM")
	}
	return admincheck.AdminOnly(sd, configChangeRights)
}
