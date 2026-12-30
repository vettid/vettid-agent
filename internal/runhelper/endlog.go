package runhelper

// The two log lines for a run that was to end at once (CodeHiddenPath)
// and whose end could not be shown, and the fixed words their `result`
// gives for why. The service's log never carries an error's text
// (AGENT-SEPARATE-ACCOUNT §3 "Logs"), so the cause is one word from this
// closed set (chosen; not in the spec). This file is plain Go, so the
// service's log test sees the same words on every platform.
const (
	MsgRunNotKilled = "a run that was to end at once could not be killed"
	MsgRunNotEnded  = "a run that was ended at once is still there"

	ResultKillFailed       = "kill_failed"        // the kill and the signals both failed, and cgroup.events was read
	ResultPopulated        = "populated"          // the cgroup still had a process after the wait
	ResultEventsOpenFailed = "events_open_failed" // cgroup.events could not be opened
	ResultEventsReadFailed = "events_read_failed" // cgroup.events could not be read
	ResultNoPopulatedLine  = "no_populated_line"  // cgroup.events had no populated line
	ResultOther            = "other"              // any other failure
)

// EndResults is the closed set of `result` words of the two lines.
var EndResults = []string{
	ResultKillFailed, ResultPopulated, ResultEventsOpenFailed,
	ResultEventsReadFailed, ResultNoPopulatedLine, ResultOther,
}
