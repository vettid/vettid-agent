package runstart

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// revokeOnce is a Folders whose Revoke fails the first time.
type revokeOnce struct{ revokes int }

func (f *revokeOnce) GrantRun(string) error       { return nil }
func (f *revokeOnce) RemoveKeyEntry(string) error { return nil }
func (f *revokeOnce) GrantSecret(string) error    { return nil }
func (f *revokeOnce) Revoke(string) error {
	f.revokes++
	if f.revokes == 1 {
		return errors.New("revoke failed")
	}
	return nil
}

type nopRecorder struct{}

func (nopRecorder) Creating(int) error                          { return nil }
func (nopRecorder) Created(int, uint32, windows.Filetime) error { return nil }
func (nopRecorder) Clear(int) error                             { return nil }

// TestRefusedPendingKeepsOnlyCleanupState: a refusal whose cleanup is left
// pending keeps, for its retry, only what the cleanup reads: the folders,
// the recorder and the slot are still there and the retry finishes the
// cleanup; the start's own fields (the value, the password, Output,
// AfterLogon) are gone from the starter the retry holds.
func TestRefusedPendingKeepsOnlyCleanupState(t *testing.T) {
	folders := &revokeOnce{}
	st := &starter{log: slog.New(slog.NewTextHandler(io.Discard, nil)), granted: true, logon: "S-1-5-5-0-1"}
	st.s = Spec{Slot: 2, Folders: folders, Record: nopRecorder{}, Log: st.log,
		Value: []byte("v"), Password: []byte("p"),
		Output:     func(*os.File, *os.File) {},
		AfterLogon: func(uint32, error) {}}
	e := refuse(StepProgramResume, errors.New("refused")).(*Error)
	st.refused(e)
	if !e.Pending || e.retry == nil {
		t.Fatalf("pending %v, retry set %v: want the cleanup left pending", e.Pending, e.retry != nil)
	}
	if st.s.Value != nil || st.s.Password != nil || st.s.Output != nil || st.s.AfterLogon != nil {
		t.Errorf("the retry's starter still holds start-only fields: value %v, password %v, output %v, after logon %v",
			st.s.Value != nil, st.s.Password != nil, st.s.Output != nil, st.s.AfterLogon != nil)
	}
	if st.s.Folders != folders || st.s.Record == nil || st.s.Slot != 2 {
		t.Errorf("the retry lost the cleanup's state: %+v", st.s)
	}
	if err := e.Finish(); err != nil || e.Pending {
		t.Fatalf("Finish: %v, pending %v", err, e.Pending)
	}
	if folders.revokes != 2 || st.granted {
		t.Errorf("revokes %d, granted %v: want the retry to revoke", folders.revokes, st.granted)
	}
}
