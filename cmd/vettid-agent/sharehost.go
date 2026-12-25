package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/share"
)

// shareWait bounds the elevated client's write of the access lists: on a
// large folder the client's walk writes the list of every file inside
// (chosen; not in the spec).
const shareWait = 30 * time.Minute

// Texts of the share op.
const (
	textShareNotBuilt   = "Shared folders are not built for this system."
	textShareUnfinished = "The folder's access list was not confirmed written, so the share stays recorded as unfinished, and status shows it. Run share again to finish it."
	textUnshareUnfinish = "The folder's entries were not confirmed removed, so the share stays recorded as being removed, and status shows it. Run share --remove again to finish it."
	textShareRunLive    = "A run of this pairing is live, so nothing was changed: a run that started before a change could keep the access it had. Wait for it to end, or restart the connector service, which ends it, then run the command again. If runs keep starting, first close the program that asks for them."
	textShareRunNotEnd  = "The end of a run of this pairing is not confirmed yet, so nothing was changed. Wait a little, or restart the connector service, then run the command again. If it stays, `vettid-agent status` says why."
)

// share answers the share op (an elevated administrator only, Admit;
// AGENT-PLAN A5.5a). It reads the request, checks the folder's form,
// records the share (pending, or being removed) before anything is
// changed, and sends the plan: the runner accounts' SIDs and the member's.
// The elevated client writes the folder's access list, never the service,
// which never opens the folder. On the client's word that it was written,
// the record is made final; on anything else it stays as it is, which
// keeps a run from starting there (share.Record.Usable). deadline sets
// the channel's deadline from now.
func (h *serviceHost) share(rw io.ReadWriter, deadline func(time.Duration)) {
	out := &consoleWriter{w: rw}
	req, err := channel.ReadShare(rw)
	if err != nil {
		fmt.Fprintln(out, "The share request could not be read.")
		out.exit(1)
		return
	}
	if h.ShareAccounts == nil {
		fmt.Fprintln(out, textShareNotBuilt)
		out.exit(1)
		return
	}
	if req.ID != "" && !share.ValidID(req.ID) {
		fmt.Fprintln(out, "The share request could not be read.")
		out.exit(1)
		return
	}
	if err := share.CheckFolder(req.Folder, h.ShareOwn); err != nil {
		fmt.Fprintf(out, "%s can't be shared: %v\n", req.Folder, err)
		out.exit(1)
		return
	}
	plan, err := h.ShareAccounts()
	if err != nil {
		fmt.Fprintf(out, "The pairing's run accounts can't be read, so nothing was changed: %v\n", err)
		out.exit(1)
		return
	}
	// No run lives through a change of a share, in any mode: a run that
	// keeps a handle opened with write keeps that access whatever the
	// list says afterwards. New runs wait until the op ends, however it
	// ends (chosen; not in the spec).
	if h.ShareHoldRuns != nil {
		release, err := h.ShareHoldRuns()
		// The hold may have waited for the slots' lock past the request's
		// deadline: set again from now, so that its refusal reaches the
		// client, and a share is not recorded only for its plan to fail
		// to go out.
		deadline(requestWait)
		if err != nil {
			fmt.Fprintln(out, shareBusyText(err))
			out.exit(1)
			return
		}
		defer release()
	}
	prior, err := share.BeginAs(h.Dir, req.Folder, req.ID, req.Write, req.Remove)
	if err != nil {
		fmt.Fprintf(out, "The share can't be recorded, so nothing was changed: %v\n", err)
		out.exit(1)
		return
	}
	h.Log.Info("a share was recorded before its access list is written", "remove", req.Remove, "write", req.Write, "was", prior.State)
	if err := channel.WriteSharePlan(rw, plan); err != nil {
		return
	}
	deadline(shareWait)
	done, err := channel.ReadShareDone(rw)
	if err != nil || !done.Applied {
		h.Log.Warn("a share's access list was not confirmed written", "remove", req.Remove, "lost", err != nil)
		if req.Remove {
			fmt.Fprintln(out, textUnshareUnfinish)
		} else {
			fmt.Fprintln(out, textShareUnfinished)
		}
		out.exit(1)
		return
	}
	if err := share.Finish(h.Dir, req.Folder, req.Write, req.Remove); err != nil {
		h.Log.Warn("a share's record could not be made final", "remove", req.Remove)
		if req.Remove {
			fmt.Fprintf(out, "The entries were removed, but the share's record still says it is being removed, so status lists it until share --remove is run again: %v\n", err)
		} else {
			fmt.Fprintf(out, "The access list was written, but the share's record can't be made final, so runs can't start in the folder until share is run again: %v\n", err)
		}
		out.exit(1)
		return
	}
	switch {
	case req.Remove:
		fmt.Fprintf(out, "%s is no longer shared with this pairing's runs. A folder moved out of it before now keeps the entries it had; remove them by hand.\n", req.Folder)
	case req.Write:
		fmt.Fprintf(out, "%s is shared with this pairing's runs, with write.\n", req.Folder)
	case prior.State != "" && prior.Write:
		fmt.Fprintf(out, "%s is shared with this pairing's runs, read-only. A folder moved out of it before now keeps the entries it had; remove them by hand.\n", req.Folder)
	default:
		fmt.Fprintf(out, "%s is shared with this pairing's runs, read-only.\n", req.Folder)
	}
	out.exit(0)
}

// shareBusyText is the refusal of a share op while runs can't be held.
func shareBusyText(err error) string {
	var busy *runBusyError
	switch {
	case errors.As(err, &busy) && busy.live:
		return textShareRunLive
	case errors.As(err, &busy) && busy.why != "":
		return fmt.Sprintf("Runs of this pairing can't be held, so nothing was changed: %s", busy.why)
	}
	return textShareRunNotEnd
}

// runBusyError is the platform's refusal to hold runs (see
// shareHoldRuns): live, a run is live; why, the run slots are not open,
// and why.
type runBusyError struct {
	live bool
	why  string
}

func (e *runBusyError) Error() string {
	switch {
	case e.live:
		return "a run is live"
	case e.why != "":
		return "no run slots: " + e.why
	}
	return "a run's end is not confirmed"
}

// shareLines is what status says of the pairing's shares: one line each,
// or why the record can't be read; nothing with no share and nothing where
// shares are not built.
func (h *serviceHost) shareLines() []string {
	if h.ShareAccounts == nil {
		return nil
	}
	rs, err := share.Load(h.Dir)
	if err != nil {
		return []string{fmt.Sprintf("Shared folders: their record can't be read (%s), so runs start in no shared folder.", share.Display(err.Error()))}
	}
	if len(rs) == 0 {
		return []string{"Shared folders: none."}
	}
	lines := []string{"Shared folders:"}
	for _, r := range rs {
		// A folder's name is shown escaped (share.Display): status runs
		// on an administrator's console.
		r.Folder = share.Display(r.Folder)
		mode := "read-only"
		if r.Write {
			mode = "with write"
		}
		switch r.State {
		case share.Final:
			lines = append(lines, fmt.Sprintf("  %s (%s)", r.Folder, mode))
		case share.Pending:
			lines = append(lines, fmt.Sprintf("  %s (unfinished: runs can't start in it; run share again to finish it)", r.Folder))
		default:
			lines = append(lines, fmt.Sprintf("  %s (being removed: runs can't start in it; run share --remove again to finish it)", r.Folder))
		}
	}
	return lines
}

// errShareNoRunners: a runner account of the pairing is not there.
var errShareNoRunners = errors.New("a run account of this pairing is not there; install it again")
