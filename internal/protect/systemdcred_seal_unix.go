//go:build !windows

package protect

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkCredToolOwner: the tool is owned by root, not writable by group or
// other, so a changed program is not what runs as root.
func checkCredToolOwner(path string) error {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return err
	}
	if st.Uid != 0 || st.Mode&0o022 != 0 {
		return errors.New("systemd-creds is not owned by root or can be changed by other accounts")
	}
	return nil
}

// credRealFS works on the files of the pairing's configuration folder, which
// root owns; every open refuses a link.
type credRealFS struct{}

func (credRealFS) Remove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (credRealFS) OpenOld(path string) (CredOld, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// What is held is looked at before anything is written to it: only a
	// regular file of root's, with one link, of a size a sealed key can
	// have, is overwritten. Another kind is left alone and the overwrite
	// reported as not done; the rename replaces it all the same (chosen;
	// not in the spec).
	o := &credOldFile{f: f}
	var st syscall.Stat_t
	switch err := syscall.Fstat(int(f.Fd()), &st); {
	case err != nil:
		o.skip = fmt.Errorf("the old file can't be read: %w", err)
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		o.skip = errors.New("the old file is not a regular file")
	case st.Nlink != 1:
		o.skip = errors.New("the old file has more than one link")
	case st.Uid != 0 && int(st.Uid) != os.Geteuid():
		o.skip = errors.New("the old file is not owned by root")
	case st.Size < 0 || st.Size > maxSealedCred:
		o.skip = fmt.Errorf("the old file's size is %d bytes", st.Size)
	}
	return o, nil
}

type credOldFile struct {
	f    *os.File
	skip error // why it is not overwritten, if it is not
}

func (o *credOldFile) Overwrite() error {
	if o.skip != nil {
		o.f.Close()
		return o.skip
	}
	st, err := o.f.Stat()
	if err != nil {
		return err
	}
	zeros := make([]byte, 4096)
	for off, left := int64(0), st.Size(); left > 0; {
		n := int64(len(zeros))
		if left < n {
			n = left
		}
		if _, err := o.f.WriteAt(zeros[:n], off); err != nil {
			return err
		}
		off += n
		left -= n
	}
	if err := o.f.Sync(); err != nil {
		return err
	}
	return o.f.Close()
}

func (o *credOldFile) Close() error { return o.f.Close() }

func (credRealFS) CheckNew(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	switch {
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		return errors.New("it is not a regular file")
	case st.Nlink != 1:
		return errors.New("it has more than one link")
	case st.Uid != 0 && int(st.Uid) != os.Geteuid():
		return errors.New("it is not owned by root")
	case st.Size <= 0 || st.Size > maxSealedCred:
		return fmt.Errorf("its size is %d bytes", st.Size)
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	return f.Sync()
}

func (credRealFS) Rename(from, to string) error { return os.Rename(from, to) }

func (credRealFS) SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
