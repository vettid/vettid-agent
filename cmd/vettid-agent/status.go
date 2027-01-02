package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/mcp"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/share"
	"github.com/vettid/vettid-agent/internal/state"
)

// statusResolve replaces the protector resolver (tests' protector).
var statusResolve state.Resolver

// statusDPAPINotices says how far this Windows account's DPAPI keys
// reach beyond this computer; tests replace it.
var statusDPAPINotices = protect.DPAPINotices

const statusUsage = `Usage: vettid-agent status --state-dir DIR [--passphrase-fd N | --passphrase-file PATH]
       vettid-agent status --name NAME

Shows the pairing, access and grants saved in DIR. It does not contact your
vault or its relay, and does not take the state directory's lock, so it
can run while ` + "`vettid-agent mcp`" + ` runs for DIR; it then shows that
process's last saved state.

With --name, it asks the connector service of that pairing, which runs in
an account of its own, and shows its answer.

Flags:
`

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of a pairing whose connector runs as a service (instead of --state-dir)")
	dir := fs.String("state-dir", "", "the state `DIR`ectory (required without --name)")
	prot := &pairing.Protectors{}
	prot.Source.AddFlags(fs)
	fs.Usage = func() {
		fmt.Fprint(stderr, statusUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *name != "" {
		if code := onlyName(fs, "status", *name, stderr, 0); code != 0 {
			return code
		}
		dropSudoTicket()
		defer dropSudoTicket()
		// What the service says (folders' names among it) is shown
		// escaped on the console (share.DisplayWriter).
		stdout, stderr = share.DisplayWriter(stdout), share.DisplayWriter(stderr)
		code := runChannelCommand("status", *name, channel.OpStatus, noRequest, stdout, stderr)
		// From an elevated process, status also sweeps the runner
		// processes (AGENT-SEPARATE-ACCOUNT §3), whether or not the
		// service answered: with no service, no run is live.
		if c := statusSweep(*name, stdout, stderr); c > code {
			code = c
		}
		// An upgrade's hold is said whether or not the service answered:
		// one that stopped part way may have left its start disabled.
		if c := statusUpgradeHold(*name, stdout, stderr); c > code {
			code = c
		}
		// The policy check's watch units that are not active (Linux, from
		// root's account).
		if c := statusPolicyWatch(stdout, stderr); c > code {
			code = c
		}
		// An entry of the policy check's requests that no pass could remove
		// (Linux, from root's account).
		if c := statusPolicyReq(*name, stdout); c > code {
			code = c
		}
		// A member-check service an install left (Windows).
		if c := statusMemberCheckLeft(stdout, stderr); c > code {
			code = c
		}
		return code
	}
	if *dir == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	prot.Dir = *dir
	defer prot.Clear()
	resolve := state.Resolver(prot.Resolve)
	if statusResolve != nil {
		resolve = statusResolve
	}
	v, err := state.ReadOnly(*dir, resolve)
	if errors.Is(err, state.ErrNotFound) {
		fmt.Fprintf(stdout, "State directory: %s\nNot paired. Run `vettid-agent pair --state-dir %s`.\n", *dir, *dir)
		return 0
	}
	if err != nil {
		if rerr := prot.ResolveErr(); rerr != nil {
			err = rerr
		}
		fmt.Fprintf(stderr, "vettid-agent status: the state file cannot be read: %v\n", err)
		return 1
	}
	rec, err := pairing.DecodeRecord(v.State)
	clear(v.State)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: %v\n", err)
		return 1
	}
	writeStatus(stdout, *dir, v, rec, time.Now())
	clear(rec.Device)
	return 0
}

// writeStatus prints the view: identifiers and times only, never keys,
// tokens or the state itself: the status of the connector that runs in
// the agent's account.
func writeStatus(w io.Writer, dir string, v *state.View, rec *pairing.Record, now time.Time) {
	writeStatusView(w, dir, v, rec, now, "", true)
}

// writeStatusView prints the view, as writeStatus does, for the
// connector's service too (serviceHost.status), with the line it gives
// for keys of a protector that has no place on the same computer's list:
// the systemd credential's, which is sealed by the service's installer.
// runsOff says runs and proxies are off (mcp.TextRunsOff): true for the
// connector in the agent's account only. The service's status says
// nothing of runs here: it adds its own lines for them (SlotLines), and
// its runs are not off for being a service.
func writeStatusView(w io.Writer, dir string, v *state.View, rec *pairing.Record, now time.Time, keyLine string, runsOff bool) {
	var dev struct {
		Name     string `json:"name"`
		VaultID  string `json:"vault_id"`
		DeviceID string `json:"device_id"`
	}
	_ = json.Unmarshal(rec.Device, &dev)
	fmt.Fprintf(w, "State directory: %s\n", dir)
	switch rec.Phase {
	case pairing.PhasePaired:
		// Stored strings came from the vault or the operator: shown
		// without control or format characters.
		fmt.Fprintf(w, "Paired: yes, as \"%s\" (device %s of vault %s), on %s\n", pairing.Sanitize(dev.Name),
			pairing.Sanitize(dev.DeviceID), pairing.Sanitize(dev.VaultID), v.CreatedAt.Local().Format("2006-01-02 15:04"))
		fmt.Fprintf(w, "Access session: %s (as last saved; the vault is not contacted)\n", access.Describe(rec.Access, now))
		writeGrants(w, rec.Leash, dev.DeviceID, now)
	case pairing.PhaseWaiting:
		if now.Before(rec.Deadline) {
			fmt.Fprintf(w, "Paired: not yet; waiting for approval on your phone until %s (run `vettid-agent pair` to keep waiting)\n", rec.Deadline.Local().Format("15:04"))
		} else {
			fmt.Fprintln(w, "Paired: no; an unfinished pairing timed out (the next `vettid-agent pair` discards it)")
		}
	default:
		fmt.Fprintln(w, "Paired: no; an unfinished pairing (the next `vettid-agent pair` discards it)")
	}
	switch v.Protector {
	case state.KeyHeldName:
		if keyLine != "" {
			fmt.Fprintln(w, keyLine)
		} else {
			fmt.Fprintln(w, "Keys: protected by a systemd credential")
		}
	case protect.PassphraseName:
		fmt.Fprintf(w, "Keys: %s\n", protect.NotMachineBound)
	default:
		fmt.Fprintf(w, "Keys: protected by %s, bound to this computer\n", protectorLabel(v.Protector))
		if v.Protector == protect.DPAPIName {
			// Owner decision, 2026-10-18: a domain account or a roaming
			// profile is not refused, but said.
			for _, n := range statusDPAPINotices() {
				fmt.Fprintf(w, "  %s\n", n)
			}
		}
	}
	if runsOff {
		// Runs and proxies need the separate-account mode (AGENT-PLAN §2
		// AG14, §11).
		fmt.Fprintln(w, mcp.TextRunsOff)
	}
	fmt.Fprintln(w, "Read without taking the state directory's lock: if `vettid-agent mcp` runs for it, this is its last saved state.")
}

func protectorLabel(name string) string {
	switch name {
	case "tpm":
		return "the TPM"
	case "dpapi":
		return "Windows DPAPI for this user"
	default:
		return fmt.Sprintf("%q", pairing.Sanitize(name))
	}
}
