//go:build linux

package main

import (
	"testing"

	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// The texts the member reads for the three refusals the resolver and the
// userdb view can cause are pinned as literals: a change to one is a decision
// to be made, not a side effect.
func TestMemberTextsOfTheViewAndResolverRefusalsArePinned(t *testing.T) {
	for _, c := range []struct{ name, got, want string }{
		{"view unsafe", textGroupsSource(checker.DetailUserdbViewUnsafe),
			"The administrator check can't be done because a folder it reads isn't set up safely on this computer, so this run or proxy is refused. This is not your doing. Tell your administrator."},
		{"view missing: try again", textGroupsSource(checker.DetailUserdbViewMissing),
			"The administrator check can't be done because it couldn't be shown that this computer takes group memberships only from the local group file, so this run or proxy is refused. This is not your doing. Try again in a minute. If it stays, tell your administrator."},
		{"kept socket", textKeptSocket,
			"something this computer's runs use to find internet addresses isn't set up safely, so no run is made; tell your administrator"},
	} {
		if c.got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, c.got, c.want)
		}
	}
	if textAdminOwnName != "The administrator check can't be done because this computer can't find its own name on the network, so this run or proxy is refused. This is not your doing. Ask your administrator to add this computer's name to /etc/hosts." {
		t.Errorf("own name text: %q", textAdminOwnName)
	}
	// the refusal says it for sudo:own_name (alone or among other reasons),
	// the next result's text replaces it, and other sudo codes keep the old one
	say := func(lr *linuxRuns) string {
		lr.mu.Lock()
		defer lr.mu.Unlock()
		return lr.notCheckedText()
	}
	lr := newAdminRuns()
	lr.applyAdmin(adminMsgGen(1, runhelper.AdminNotChecked, "sudo:own_name"))
	if say(lr) != textAdminOwnName {
		t.Errorf("%q", say(lr))
	}
	lr.applyAdmin(adminMsgGen(2, runhelper.AdminNotChecked, "sudo:stderr"))
	if say(lr) != textAdminNotChecked {
		t.Errorf("%q", say(lr))
	}
	lr.applyAdmin(adminMsgGen(3, runhelper.AdminNotChecked, "unparsed:sudo_ll", "sudo:own_name"))
	if say(lr) != textAdminOwnName {
		t.Errorf("%q", say(lr))
	}
	lr.applyAdmin(adminMsgGen(4, runhelper.AdminClear))
	if say(lr) != textAdminNotChecked {
		t.Errorf("%q", say(lr))
	}
	if textHelperCodes[runhelper.CodeKeptSocket] != textKeptSocket {
		t.Errorf("the run-error table has %q for kept_socket", textHelperCodes[runhelper.CodeKeptSocket])
	}
}
