//go:build linux

package main

import (
	"errors"
	"fmt"

	"github.com/vettid/vettid-agent/internal/channel"
)

// accountsState is the result of the accounts check at the service's
// start (AGENT-LINUX-RUNTIME §4): a service whose accounts are not kept
// apart still serves pair, forget and status, but refuses runs and
// proxies, and status says why.
type accountsState struct {
	name string
	err  error
}

func newAccountsState(n string, err error) *accountsState { return &accountsState{name: n, err: err} }

// RunsRefused is the reason runs and proxies are refused, or nil. The
// run starters of the later parts of A5.6 take it before they start
// anything.
func (a *accountsState) RunsRefused() error { return a.err }

// code is the refusal as a fixed word, for the log.
func (a *accountsState) code() string {
	var ae *channel.AccountsError
	if errors.As(a.err, &ae) {
		return string(ae.Reason)
	}
	return "accounts_unread"
}

// lines is what status adds (the host's SlotLines).
func (a *accountsState) lines() []string {
	if a.err == nil {
		return nil
	}
	return []string{textRunsRefused(a.err)}
}

// textRunsRefused is status's text for a refusal of runs and proxies.
// The texts are NEW and owed; each names what to fix and nothing the
// accounts' uids or names (chosen; not in the spec).
func textRunsRefused(err error) string {
	const lead = "Runs and proxies are off: "
	var ae *channel.AccountsError
	if !errors.As(err, &ae) {
		return lead + "the connector could not check that its accounts are kept apart from yours and from administrators. Tell your administrator."
	}
	var why string
	switch ae.Reason {
	case channel.ReasonAccountMissing:
		why = "an account of this pairing is missing, is not the one its configuration names, or the connector's own group is not its primary group"
	case channel.ReasonMemberIsRoot:
		why = "the member is the root account"
	case channel.ReasonConnectorIsMember:
		why = "the connector's account is the member's account, or root"
	case channel.ReasonRunnerIsMember:
		why = "a run account is the member's account, or root"
	case channel.ReasonRunnersNotApart:
		why = "the two run accounts are not two different accounts other than the connector's"
	case channel.ReasonConnectorAdmin:
		why = "the connector's account is in a group that gives an administrator's rights"
	case channel.ReasonRunnerAdmin:
		why = "a run account is in a group that gives an administrator's rights"
	case channel.ReasonRunnerGrouped:
		why = "a run account is in the connector's group or the member's group"
	case channel.ReasonConnectorInMember:
		why = "the connector's account is in the member's group"
	case channel.ReasonMemberInConnector:
		why = "the member is in the connector's group"
	case channel.ReasonRunnerGroupShared:
		why = "a run account's own group has members, or is another account's primary group"
	case channel.ReasonAccountAliased:
		why = "an account of this pairing, or the member's, has more than one name or more than one entry"
	case channel.ReasonServiceGroups:
		why = "the connector holds a group other than its own"
	case channel.ReasonMemberGroup:
		why = "the member's group for this pairing lists another account, or is another account's primary group"
	case channel.ReasonConnectorGroup:
		why = "the connector's own group has members, or is another account's primary group"
	default:
		why = "its accounts are not kept apart"
	}
	return fmt.Sprintf("%s%s. Tell your administrator.", lead, why)
}
