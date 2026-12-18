package admincheck

import (
	"errors"
	"io/fs"
	"testing"
)

func TestStatReaders(t *testing.T) {
	stat := []byte("4242 (a) b (c) Z 17 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10 0")
	if StatState(stat) != 'Z' || StatStartTime(stat) != 987654 {
		t.Errorf("state %q start %d", StatState(stat), StatStartTime(stat))
	}
	if StatState([]byte("junk")) != 0 || StatStartTime([]byte(") ")) != 0 {
		t.Error("broken lines should read as 0")
	}
	if set, found := StatusNoNewPrivs("Name:\tx\nNoNewPrivs:\t1\n"); !set || !found {
		t.Error("NoNewPrivs 1")
	}
	if set, found := StatusNoNewPrivs("NoNewPrivs:\t0\n"); set || !found {
		t.Error("NoNewPrivs 0")
	}
	if _, found := StatusNoNewPrivs("NoNewPrivs:\tx\n"); found {
		t.Error("NoNewPrivs junk")
	}
	if _, found := StatusNoNewPrivs("Name:\tx\n"); found {
		t.Error("no line")
	}
}

func TestSessionKind(t *testing.T) {
	for _, c := range []struct {
		seat, active bool
		want         Kind
	}{{false, false, NoSession}, {false, true, NoSession}, {true, true, Active}, {true, false, Inactive}} {
		if got := SessionKind(c.seat, c.active); got != c.want {
			t.Errorf("seat %v active %v: %v", c.seat, c.active, got)
		}
	}
}

func TestReadConditions(t *testing.T) {
	files := map[string]string{"/etc/nsswitch.conf": "passwd: files\nsudoers: files sss # x\n"}
	read := func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, fs.ErrNotExist
	}
	c, err := ReadConditions(read)
	if err != nil || !c.FwupdOnlyTrusted || c.LocalSudoRules {
		t.Errorf("%+v %v", c, err)
	}
	files["/etc/nsswitch.conf"] = "SUDOERS:\tfiles [NOTFOUND=return]\n"
	files["/etc/fwupd/fwupd.conf"] = "[fwupd]\nOnlyTrusted=false\n"
	if c, err := ReadConditions(read); err != nil || c.FwupdOnlyTrusted || !c.LocalSudoRules {
		t.Errorf("%+v %v", c, err)
	}
	delete(files, "/etc/nsswitch.conf")
	if _, err := ReadConditions(read); err == nil {
		t.Error("no nsswitch.conf read as fine")
	}
	boom := errors.New("boom")
	if _, err := ReadConditions(func(string) ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Error("an unreadable file was skipped")
	}
}
