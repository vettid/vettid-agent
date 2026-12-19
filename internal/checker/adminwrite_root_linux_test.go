//go:build linux

package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
)

const rootTestGID = 4242 // a group id no account needs to have

// rootAdminEnv is a pairing's configuration folder as root has it, walked
// from "/" with root's owner at every level (as production), and a writer
// with the real lock on it.
func rootAdminEnv(t *testing.T) (*AdminWriter, string) {
	t.Helper()
	base := rootTempBase(t)
	t.Cleanup(func() { os.RemoveAll(base) })
	dir := filepath.Join(base, "cfg")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	rel := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	w := &AdminWriter{
		Chain: Chain{Start: "/", Rel: rel, Owner: 0},
		GID:   func() (uint32, error) { return rootTestGID, nil },
		Lock:  func(ctx context.Context) (func(), error) { return waitLock(ctx, dir, 10*time.Second) },
		Now:   time.Now,
		Gap:   0,
		Wait:  func(context.Context, time.Duration) error { return nil },
	}
	return w, dir
}

// The file is root's, in the connector's group, mode 0640, one link, and
// the reader accepts it; with another group, mode or owner it does not.
func TestRootAdminJSONOwnerGroupAndMode(t *testing.T) {
	rootTest(t)
	w, dir := rootAdminEnv(t)
	check, _ := checks(clearPolicy(hexD))
	if _, err := w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, AdminName)
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Gid != rootTestGID || st.Mode&0o7777 != 0o640 || st.Nlink != 1 {
		t.Fatalf("mode %o uid %d gid %d", st.Mode, st.Uid, st.Gid)
	}
	f, found, err := w.Read()
	if err != nil || !found || f.Policy.D != hexD {
		t.Fatalf("%v %v %+v", err, found, f)
	}
	for name, change := range map[string]func(){
		"another group": func() { os.Chown(p, 0, 4343) },
		"mode 0660":     func() { os.Chmod(p, 0o660) },
		"mode 0600":     func() { os.Chmod(p, 0o600) },
		"another owner": func() { os.Chown(p, 65534, rootTestGID) },
	} {
		change()
		if _, found, err := w.Read(); err != nil || found {
			t.Errorf("%s: found %v err %v", name, found, err)
		}
		os.Chown(p, 0, rootTestGID)
		os.Chmod(p, 0o640)
	}
	if _, found, err := w.Read(); err != nil || !found {
		t.Fatalf("restored: %v %v", found, err)
	}
	// A file of another owner is replaced by a root's, and nothing is
	// carried forward from it.
	os.Chown(p, 65534, rootTestGID)
	if _, err := w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(p, &st); err != nil || st.Uid != 0 || st.Gid != rootTestGID || st.Mode&0o7777 != 0o640 {
		t.Fatalf("%v %+v", err, st)
	}
}

// The real lock held by another process (here, another descriptor) keeps the
// writer out: it waits its time and writes nothing.
func TestRootAdminJSONWaitsForTheLock(t *testing.T) {
	rootTest(t)
	w, dir := rootAdminEnv(t)
	held, err := channel.TakeLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	w.Lock = func(ctx context.Context) (func(), error) { return waitLock(ctx, dir, 600*time.Millisecond) }
	check, _ := checks(clearPolicy(hexD))
	if _, err := w.RecordPolicy(context.Background(), check); !errors.Is(err, ErrLockWait) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, AdminName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written without the lock")
	}
	// Given up in the middle of the wait, it goes through.
	w.Lock = func(ctx context.Context) (func(), error) { return waitLock(ctx, dir, 10*time.Second) }
	time.AfterFunc(500*time.Millisecond, held)
	if _, err := w.RecordPolicy(context.Background(), check); err != nil {
		t.Fatal(err)
	}
}

// updateSudo is another writer of admin.json, as the elevated status will be
// (§11.4): under the same lock it reads the file and writes it again with
// its own part changed. Each call counts one more in the sudo part's time.
func updateSudo(t *testing.T, w *AdminWriter) {
	t.Helper()
	release, err := w.Lock(context.Background())
	if err != nil {
		t.Error(err)
		return
	}
	defer release()
	dirfd, err := w.Chain.Open()
	if err != nil {
		t.Error(err)
		return
	}
	defer unix.Close(dirfd)
	f, found, err := w.readIn(dirfd, rootTestGID)
	if err != nil || !found {
		t.Errorf("read: %v %v", err, found)
		return
	}
	f.Parts.Sudo = AdminPart{Made: f.Parts.Sudo.Made + 1, Result: ResultClear}
	f.Result = f.Canon().Merge()
	b, err := f.Marshal()
	if err != nil {
		t.Error(err)
		return
	}
	if err := WriteOwnedFileAt(dirfd, ".status.tmp", dirfd, AdminName, b, AdminMode, rootTestGID, true); err != nil {
		t.Error(err)
	}
}

// The policy writer and another writer, at the same time, many times: no
// write of either is lost, because each reads the file and writes it under
// the lock. Without the lock one's old read overwrites the other's write.
func TestRootAdminJSONConcurrentWritersUnderTheLock(t *testing.T) {
	rootTest(t)
	w, dir := rootAdminEnv(t)
	// Start from a file the other writer can count on.
	check0, _ := checks(clearPolicy(hexD))
	f0, err := w.RecordPolicy(context.Background(), check0)
	if err != nil {
		t.Fatal(err)
	}
	base := f0.Parts.Sudo.Made
	const rounds = 150
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			updateSudo(t, w)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			d := clearPolicy(hexD)
			d.Files = []FileDigest{{Path: "/usr/bin/p" + jsonInt(i), Digest: hexD}}
			check, _ := checks(d)
			if _, err := w.RecordPolicy(context.Background(), check); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	wg.Wait()
	f, found, err := w.Read()
	if err != nil || !found {
		t.Fatalf("%v %v", err, found)
	}
	if got := f.Parts.Sudo.Made - base; got != rounds {
		t.Fatalf("a write was lost: the other writer's count is %d, want %d", got, rounds)
	}
	if len(f.Policy.Files) != 1 || f.Policy.Files[0].Path != "/usr/bin/p"+jsonInt(rounds-1) {
		t.Fatalf("the policy writer's last write is not the file's: %+v", f.Policy.Files)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 { // admin.json and lock
		t.Fatalf("%v", ents)
	}
}
