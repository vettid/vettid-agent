//go:build linux

package main

// The member's texts for the policy part that the run helper's comparison
// found "not checked" (AGENT-LINUX-RUNTIME §11.4, "Who tries again" and "C7h"
// point 5): the helper has asked for a new pass on its schedule, and the text
// says what could not be checked and what to do. The first text is for the
// first five minutes after the helper's first request; the second for a check
// that is still not settled after that (the helper says so with
// runhelper.CodePartStill after the code). The wording is the owner's.
//
// While external:policycheck stands (buildHold), the refusal says "not
// available in this build" for these codes and these texts are not shown; the
// lifting of the hold removes the match of buildHold, and these are then what
// the member reads.

import (
	"slices"

	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/runhelper"
)

// What could not be checked (the <what> of the texts).
const (
	whatPolkit     = "polkit's settings"
	whatAccounts   = "the account files"
	whatGroupsFrom = "where the computer's groups come from"
	// whatHelpers is for the allowed helper programs' files; no code of the
	// comparison names it until the comparison of those files is built.
	whatHelpers = "a program that polkit can run as an administrator"
	whatVersion = "this connector's version against the last check"
	whatResult  = "the result of the last administrator check"
)

// partWhats says what each code of the run helper's comparison is about
// (chosen; not in the spec, which has no word for each code):
//   - part_missing, part_unread: the file of the last check is not there or
//     can't be read;
//   - part_pending: a pass has not recorded its result (a marker, or a
//     record that does not let the part count), or the boot can't be told;
//   - part_view: no settled look at the marker and the part twice;
//   - part_not_checked: the last check itself did not finish (or found an
//     administrator): its subject is polkit's settings;
//   - part_build: another version of the connector wrote the part;
//   - part_subgid_*: /etc/subgid, nsswitch.conf and /etc/group;
//   - part_groupsrc: the group sources.
var partWhats = map[string]string{
	runhelper.CodePartMissing:          whatResult,
	runhelper.CodePartUnread:           whatResult,
	runhelper.CodePartPending:          whatResult,
	runhelper.CodePartView:             whatResult,
	runhelper.CodePartNotChecked:       whatPolkit,
	runhelper.CodePartBuild:            whatVersion,
	runhelper.CodePartSubgidNotChecked: whatAccounts,
	runhelper.CodePartSubgidOverlap:    whatAccounts,
	runhelper.CodePartSubgidUndecided:  whatAccounts,
	runhelper.CodePartGroupSources:     whatGroupsFrom,
}

// partNotChecked finds the code of the comparison among the reasons of a
// not-checked result, says what it is about, and whether the helper says five
// minutes have passed since its first request. ok is false when no reason is
// a code of the comparison.
func partNotChecked(reasons []string) (what string, still, ok bool) {
	for _, r := range reasons {
		if w, found := partWhats[r]; found && !ok {
			what, ok = w, true
		}
	}
	return what, slices.Contains(reasons, runhelper.CodePartStill), ok
}

// textPartNotChecked is the refusal for a part that could not be checked:
// within five minutes of the first request it says to try again in a minute;
// after that it names the command for the administrator, for pairing n.
func textPartNotChecked(what string, still bool, n string) string {
	if !still {
		return "The connector could not check " + what + " just now, so this was refused. Try again in a minute."
	}
	return "The connector still could not check " + what + ", so this was refused. Ask your administrator to run, in a terminal where no agent runs: /usr/bin/sudo " + install.ProgramPath + " status --name " + n
}
