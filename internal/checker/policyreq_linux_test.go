//go:build linux

package checker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The helper's request is one that the policy-check oneshot accepts with
// §3.1's checks: a name of 32 lowercase hexadecimal digits, a regular file of
// the right owner with one link and mode 0600, holding exactly {"v":1,"id":...}.
// Read with listRequests, the function the pass empties req/ with, it is
// listed as valid, and nothing is left in tmp/ or quarantined.
func TestRequestPolicyPassMakesAValidRequest(t *testing.T) {
	ch, dir := newPolicyEnv(t)
	if err := RequestPolicyPass(ch); err != nil {
		t.Fatal(err)
	}
	if n := entries(t, filepath.Join(dir, "tmp")); len(n) != 0 {
		t.Errorf("tmp/: %v", n)
	}
	names := entries(t, filepath.Join(dir, "req"))
	if len(names) != 1 || !ValidID(names[0]) {
		t.Fatalf("req/: %v", names)
	}
	fi, err := os.Lstat(filepath.Join(dir, "req", names[0]))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "req", names[0])); string(b) != `{"v":1,"id":"`+names[0]+`"}` {
		t.Errorf("%q", b)
	}
	req, err := ch.Open(ReqName)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(req)
	if ids := listRequests(ch, PolicyCheckQuarantine, req, ch.Owner); len(ids) != 1 || ids[0] != names[0] {
		t.Errorf("the pass's own check: %v", ids)
	}
	if n := entries(t, filepath.Join(dir, "quarantine")); len(n) != 0 {
		t.Errorf("quarantine: %v", n)
	}
	// A second request is another entry: each asks for a pass, and the pass
	// answers all that wait in one (the path unit's, §3.6).
	if err := RequestPolicyPass(ch); err != nil {
		t.Fatal(err)
	}
	if n := entries(t, filepath.Join(dir, "req")); len(n) != 2 {
		t.Errorf("req/: %v", n)
	}
	// The pass empties req/, as the oneshot does at its start.
	EmptyPolicyRequests(ch, time.Now())
	if n := entries(t, filepath.Join(dir, "req")); len(n) != 0 {
		t.Errorf("after the pass: %v", n)
	}
}

// The folders are walked with the chain's checks: a missing folder, a folder
// open to others, and a link are refused, and nothing is written.
func TestRequestPolicyPassRefusesWrongFolders(t *testing.T) {
	ch, dir := newPolicyEnv(t)
	if err := os.Chmod(filepath.Join(dir, "req"), 0o770); err != nil {
		t.Fatal(err)
	}
	if err := RequestPolicyPass(ch); err == nil {
		t.Error("a req/ open to the group")
	}
	_ = os.Chmod(filepath.Join(dir, "req"), 0o700)
	if err := os.Chmod(filepath.Join(dir, "tmp"), 0o707); err != nil {
		t.Fatal(err)
	}
	if err := RequestPolicyPass(ch); err == nil {
		t.Error("a tmp/ open to others")
	}
	_ = os.Chmod(filepath.Join(dir, "tmp"), 0o700)
	if err := os.Remove(filepath.Join(dir, "req")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "quarantine"), filepath.Join(dir, "req")); err != nil {
		t.Fatal(err)
	}
	if err := RequestPolicyPass(ch); err == nil {
		t.Error("a link for req/")
	}
	if n := entries(t, filepath.Join(dir, "quarantine")); len(n) != 0 {
		t.Errorf("written through a link: %v", n)
	}
	if n := entries(t, filepath.Join(dir, "tmp")); len(n) != 0 {
		t.Errorf("tmp/: %v", n)
	}
	// A folder that is not there.
	if err := RequestPolicyPass(Chain{Start: ch.Start, Rel: []string{"nowhere"}, Owner: ch.Owner}); err == nil {
		t.Error("no folder")
	}
}

// policycheck.json: canonical bytes only, with a boot id and times that make
// sense.
func TestPolicyAskFile(t *testing.T) {
	boot := "11111111-1111-1111-1111-111111111111"
	good := PolicyAsk{Boot: boot, First: 5, Last: 9}
	b, _ := good.Marshal()
	if got, err := ParsePolicyAsk(b); err != nil || got != good {
		t.Fatalf("%+v %v", got, err)
	}
	// The window restarted: no first time, the last kept.
	b, _ = PolicyAsk{Boot: boot, Last: 9}.Marshal()
	if _, err := ParsePolicyAsk(b); err != nil {
		t.Errorf("a restarted window: %v", err)
	}
	for name, in := range map[string]string{
		"an unknown field": `{"boot":"` + boot + `","first":1,"last":2,"x":1}`,
		"not canonical":    ` {"boot":"` + boot + `","first":1,"last":2}`,
		"field order":      `{"first":1,"boot":"` + boot + `","last":2}`,
		"a bad boot":       `{"boot":"x","first":1,"last":2}`,
		"a negative time":  `{"boot":"` + boot + `","first":-1,"last":2}`,
		"last before":      `{"boot":"` + boot + `","first":3,"last":2}`,
		"empty":            ``,
		"two objects":      `{"boot":"` + boot + `","first":1,"last":2}{}`,
		"not an object":    strings.Repeat("[", 3),
	} {
		if _, err := ParsePolicyAsk([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
