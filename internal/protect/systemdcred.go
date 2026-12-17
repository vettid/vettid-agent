//go:build !windows

package protect

// The systemd-cred protector (AGENT-LINUX-RUNTIME §5; AGENT-PLAN §4.2, "In
// the separate-account mode", Linux): the state file's data key is a
// systemd credential, sealed by root (internal/syscred) and loaded by the
// connector's unit with LoadCredentialEncrypted=. systemd decrypts it at
// each start into a folder only the service's account and root can read.
// This protector reads the 32 bytes from there and from nowhere else:
//
//   - the folder is $CREDENTIALS_DIRECTORY, and the file in it is named
//     vettid-<n>-data-key, <n> being the pairing's name;
//   - it never reads the sealed .cred file, and takes no key, no path and
//     no environment value other than that folder from anywhere;
//   - the folder is opened without following a link, the file relative to
//     it without following one either, and the file must be a regular
//     file with one link, owned by this account or root, readable by no
//     one else (systemd shows its ACL's mask in the group bits, which are
//     allowed for root's group or this account's), and exactly 32 bytes.
//
// The key is not in the state file: its header has no wrapped_key member
// (state.KeyHeldName, state.KeyHolder). Wrap only checks that the key it
// is given is the credential's, so a store can not seal a state file under
// a key that the next start would not load. Wipe deletes nothing: the
// service can not remove the sealed file, which an elevated `forget`
// replaces (AGENT-PLAN §4.2, "Wipe in the separate-account mode").

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/state"
)

// SystemdCredName is the protector's name in the state file's header.
const SystemdCredName = state.KeyHeldName

// credentialsEnv is the one environment variable the protector reads.
const credentialsEnv = "CREDENTIALS_DIRECTORY"

// ErrCredentialMissing: the credential is not there to read (no
// credentials folder, or no file in it): the unit was started without it.
var ErrCredentialMissing = errors.New("the data key credential is not there")

// ErrCredentialSize: the credential is there but is not 32 bytes. Like a
// missing credential, a new key (pair --restart) is what mends it.
var ErrCredentialSize = errors.New("the data key credential is not the size of a key")

// ErrCredentialUnsafe: the credential or its folder is not as systemd makes
// them (a link, another owner, a mode others can use, another kind of
// file, more than one link). That is not mended by a new key: the unit's
// setup is not what the installer wrote, or something changed the files.
var ErrCredentialUnsafe = errors.New("the data key credential's folder or file is not as expected")

func credUnsafe(msg string) error { return fmt.Errorf("%w: %s", ErrCredentialUnsafe, msg) }

func credUnsafeErr(msg string, err error) error {
	return fmt.Errorf("%w: %s: %v", ErrCredentialUnsafe, msg, err)
}

// CredentialName is the credential's name for pairing n: systemd refuses
// to load a credential under another name than it was sealed with, which
// binds it to the pairing.
func CredentialName(n string) string { return "vettid-" + n + "-data-key" }

// SystemdCred is the protector of pairing n's service.
type SystemdCred struct {
	name   string
	getenv func(string) string
	// acl reads an open file's POSIX ACL; tests replace it.
	acl func(fd int) ([]byte, error)
}

var _ state.KeyHolder = (*SystemdCred)(nil)

// NewSystemdCred returns the protector of pairing n's service, which
// reads $CREDENTIALS_DIRECTORY/vettid-<n>-data-key.
func NewSystemdCred(n string) *SystemdCred {
	return &SystemdCred{name: n, getenv: os.Getenv, acl: readACL}
}

// Name returns "systemd-cred".
func (*SystemdCred) Name() string { return SystemdCredName }

// ReadKey reads the data key from the credential, a fresh copy each time
// that the caller clears.
func (p *SystemdCred) ReadKey() ([]byte, error) {
	if !channel.ValidName(p.name) {
		return nil, credUnsafe("the pairing's name is not valid")
	}
	dir := p.getenv(credentialsEnv)
	if dir == "" {
		return nil, fmt.Errorf("%w: the unit has no credentials folder", ErrCredentialMissing)
	}
	if !isCleanAbs(dir) {
		return nil, credUnsafe("the credentials folder's path is not an absolute, clean path")
	}
	self := uint32(os.Getuid())
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil, fmt.Errorf("%w: the credentials folder is missing", ErrCredentialMissing)
	case err != nil:
		return nil, credUnsafeErr("the credentials folder can't be opened as a folder", err)
	}
	defer unix.Close(dfd)
	var dst unix.Stat_t
	if err := unix.Fstat(dfd, &dst); err != nil {
		return nil, credUnsafeErr("the credentials folder can't be read", err)
	}
	if dst.Uid != 0 && dst.Uid != self {
		return nil, credUnsafe("the credentials folder is owned by another account")
	}
	// systemd makes the folder root's, mode 0550, with an ACL for the
	// service's account; a file mode shows that ACL's mask in its group
	// bits, so the group bits are allowed when the group is root's or this
	// account's, and nothing for others.
	if dst.Mode&0o027 != 0 || (dst.Mode&0o050 != 0 && dst.Gid != 0 && dst.Gid != uint32(os.Getgid())) {
		return nil, credUnsafe("the credentials folder can be changed by other accounts")
	}
	if err := p.checkACL(dfd, true, self, dst.Uid); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(dfd, CredentialName(p.name), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil, fmt.Errorf("%w: no file in the credentials folder", ErrCredentialMissing)
	case errors.Is(err, unix.ELOOP):
		return nil, credUnsafe("the credential is a link, not a file")
	case err != nil:
		return nil, credUnsafeErr("the credential can't be opened", err)
	}
	f := os.NewFile(uintptr(fd), "credential")
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, credUnsafeErr("the credential can't be read", err)
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, credUnsafe("the credential is not a regular file")
	case st.Nlink != 1:
		return nil, credUnsafe("the credential has more than one link")
	case st.Uid != 0 && st.Uid != self:
		return nil, credUnsafe("the credential is owned by another account")
	case st.Mode&0o277 != 0 && !(st.Mode&0o277 == st.Mode&0o040 && (st.Gid == 0 || st.Gid == uint32(os.Getgid()))):
		// systemd's file is 0400 or, with the ACL's mask, 0440 (read for
		// the group, root's or this account's, none for others, no write).
		return nil, credUnsafe("the credential can be read by other accounts")
	case st.Size != state.DataKeyLen:
		return nil, fmt.Errorf("%w: the credential is not %d bytes", ErrCredentialSize, state.DataKeyLen)
	}
	if err := p.checkACL(int(f.Fd()), false, self, st.Uid); err != nil {
		return nil, err
	}
	// One byte more than the key, so that a file that grew is seen.
	buf := make([]byte, state.DataKeyLen+1)
	n, err := io.ReadFull(f, buf)
	if n != state.DataKeyLen || !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(buf)
		return nil, fmt.Errorf("%w: the credential is not %d bytes", ErrCredentialSize, state.DataKeyLen)
	}
	key := append([]byte(nil), buf[:state.DataKeyLen]...)
	clear(buf)
	return key, nil
}

func isCleanAbs(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsRune(p, 0)
}

// DataKey is the data key for a new state file (state.KeyHolder).
func (p *SystemdCred) DataKey() ([]byte, error) { return p.ReadKey() }

// Wrap checks that dataKey is the credential's and returns no bytes: the
// state file has no wrapped key.
func (p *SystemdCred) Wrap(dataKey []byte) ([]byte, error) {
	key, err := p.ReadKey()
	if err != nil {
		return nil, err
	}
	defer clear(key)
	if subtle.ConstantTimeCompare(key, dataKey) != 1 {
		return nil, errors.New("the data key is not the credential's")
	}
	return nil, nil
}

// Unwrap returns the credential's key; the state file has no wrapped key,
// so any given is refused.
func (p *SystemdCred) Unwrap(wrapped []byte) ([]byte, error) {
	if len(wrapped) != 0 {
		return nil, errors.New("this protector keeps no wrapped key")
	}
	return p.ReadKey()
}

// Wipe deletes nothing: the service can not remove the sealed credential,
// which an elevated `forget` replaces with a placeholder.
func (*SystemdCred) Wipe() error { return nil }

// checkACL checks the POSIX ACL of the open folder or file, if it has one:
// only systemd's grant to the service's own uid is accepted, and then the
// owner must be root (systemd makes both root's; without an ACL the service
// account may own the file instead).
func (p *SystemdCred) checkACL(fd int, folder bool, self, owner uint32) error {
	read := p.acl
	if read == nil {
		read = readACL
	}
	blob, err := read(fd)
	if err != nil {
		return credUnsafeErr("the ACL can't be read", err)
	}
	if blob == nil {
		return nil
	}
	if owner != 0 {
		return credUnsafe("a folder or file with an ACL is not root's")
	}
	if err := checkCredACL(blob, folder, self); err != nil {
		return credUnsafe(err.Error())
	}
	return nil
}
