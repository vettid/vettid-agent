//go:build devstack

package devstack

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/access"
)

// pairAgent pairs a new connector with m's vault: device.pair.create
// (role agent), `vettid-agent pair` with the link, the SAS compared on
// both sides, and device.pair.approve with sessionSeconds. It returns
// the connector and its device id.
func pairAgent(ctx context.Context, t *testing.T, s *Stack, m *Member, sessionSeconds int) (*Agent, string) {
	t.Helper()
	a := newAgent(t, s)
	r := m.request(ctx, "device.pair.create", `{"role":"agent"}`)
	if r.Error != "" {
		fatalf(t, "device.pair.create: %s", safeCode(r.Error))
	}
	link, pid := field(t, r.Body, "link"), field(t, r.Body, "pairing_id")
	p := a.pair(ctx, link)
	sas := p.sas(t)
	ev := m.waitEvent(ctx, "device.pair.pending", has("pairing_id", pid), 2*time.Minute)
	if got := field(t, ev.Body, "sas"); got != sas {
		fatalf(t, "SAS: the connector shows %s, the phone %s", sas, got)
	}
	if role := field(t, ev.Body, "role"); role != "agent" {
		fatalf(t, "device.pair.pending role %q", role)
	}
	m.unlock(ctx)
	body, _ := json.Marshal(map[string]any{"pairing_id": pid, "session_seconds": sessionSeconds})
	if r := m.request(ctx, "device.pair.approve", string(body)); r.Error != "" {
		fatalf(t, "device.pair.approve: %s", safeCode(r.Error))
	}
	code, out := p.wait(t)
	if code != 0 || !strings.Contains(out, "Paired with your vault.") {
		fatalf(t, "pair: exit %d\n%s", code, out)
	}
	if st := a.status(ctx); !strings.Contains(st, "Paired") && !strings.Contains(st, "paired") {
		fatalf(t, "status after pairing:\n%s", st)
	}
	return a, agentDeviceID(ctx, t, m)
}

// agentDeviceID returns the device id of the vault's (one) agent device.
func agentDeviceID(ctx context.Context, t *testing.T, m *Member) string {
	t.Helper()
	r := m.request(ctx, "device.list", `{}`)
	var l struct {
		Devices []struct {
			ID    string `json:"id"`
			Kind  string `json:"kind"`
			State string `json:"state"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(r.Body, &l); err != nil {
		fatalf(t, "device.list: %v", err)
	}
	id := ""
	for _, d := range l.Devices {
		if d.Kind == "agent" && d.State == "active" {
			if id != "" {
				fatalf(t, "device.list: more than one agent")
			}
			id = d.ID
		}
	}
	if id == "" {
		fatalf(t, "device.list: no agent: %s", r.Body)
	}
	return id
}

var statusAnswered = regexp.MustCompile(`msg=response type=vault\.status .*ok=true`)

// TestExitA2 is AGENT-PLAN §6 A2's exit test: enroll a test vault with
// vaultctl, create and unlock its credential, pair the connector with
// session_seconds 600, compare the SAS on both sides, see vault.status
// answered, end the session from the app (no new request during the
// quiet period that starts; README "Access sessions and status"),
// request a new one after it and approve it, unlink, and see the
// connector wipe itself; a rejected pairing ends with "Rejected on your
// phone". The quiet period is waited out for real: 10 minutes.
func TestExitA2(t *testing.T) {
	s := devStack(t)
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Minute)
	defer cancel()

	logln(t, "enroll a test vault (api-enroll creates the credential) and unlock its credential")
	m := newMember(ctx, t, s)

	logln(t, "pair with session_seconds 600; the SAS matches on both sides")
	a, dev := pairAgent(ctx, t, s, m, 600)

	logln(t, "vault.status is answered; the first access session is active")
	c := a.mcp(ctx)
	if _, ok := c.Stderr.wait(statusAnswered, time.Minute); !ok {
		fatalf(t, "no vault.status answer:\n%s", c.Stderr)
	}
	in := c.waitInfo(ctx, "active", func(in map[string]any) bool { return in["access_session"] == "active" }, time.Minute)
	if in["device_id"] != dev || in["last_contact"] == nil {
		fatalf(t, "connection_info: %v (device %s)", in, dev)
	}

	logln(t, "the app ends the session")
	m.must(ctx, "session", "end", "-device", dev)
	c.waitInfo(ctx, "ended", func(in map[string]any) bool { return in["access_session"] == "none" }, time.Minute)
	// The quiet period started when the connector applied
	// device.session.ended, which is before it showed the session as none.
	quietEnd := time.Now().Add(access.QuietAfterRefusal)

	logln(t, "a tool call right away gets the quiet period after an ended session, and asks the phone nothing")
	out, isErr := c.call(ctx, "leash.list_available", nil)
	if msg, _ := out["message"].(string); !isErr || code(out) != "access_denied" ||
		!strings.HasPrefix(msg, "Access was ended on your phone. No new request is sent before ") {
		fatalf(t, "list_available after the app ended the session: %s", maskedAny(out))
	}

	logf(t, "wait out the quiet period (%v)", access.QuietAfterRefusal)
	select {
	case <-time.After(time.Until(quietEnd) + 5*time.Second):
	case <-ctx.Done():
		fatal(t, ctx.Err())
	}
	m.keep(objects(m.must(ctx, "events", "-wait", "3s")))
	if _, ok := m.take("device.session.pending", has("device_id", dev)); ok {
		fatal(t, "a session request was sent during the quiet period")
	}

	logln(t, "then a tool call asks for a new session; the app approves it")
	out, isErr = c.call(ctx, "leash.list_available", nil)
	if !isErr || code(out) != "access_requested" {
		fatalf(t, "list_available without a session: %s", maskedAny(out))
	}
	ev := m.waitEvent(ctx, "device.session.pending", has("device_id", dev), 2*time.Minute)
	if n := jsonInt(ev.Body, "seconds"); n != 3600 {
		errorf(t, "device.session.pending seconds %d, want 3600 (--access-minutes 60)", n)
	}
	m.obj(ctx, "session", "approve", "-id", field(t, ev.Body, "request_id"), "-seconds", "600")
	c.waitInfo(ctx, "active again", func(in map[string]any) bool { return in["access_session"] == "active" }, time.Minute)

	logln(t, "unlink: the connector wipes itself")
	if r := m.request(ctx, "device.unlink", `{"device_id":"`+dev+`"}`); r.Error != "" {
		fatalf(t, "device.unlink: %s", safeCode(r.Error))
	}
	if _, ok := c.Stderr.wait(regexp.MustCompile(regexp.QuoteMeta("This agent was removed from your vault. Its keys have been deleted from this computer.")), 2*time.Minute); !ok {
		fatalf(t, "no unlink notice:\n%s", c.Stderr)
	}
	if code := c.close(); code != 1 {
		errorf(t, "mcp exit code after the unlink: %d, want 1", code)
	}
	if st := a.status(ctx); !strings.Contains(st, "Not paired.") {
		fatalf(t, "status after the unlink:\n%s", st)
	}
	a.assertWiped()

	logln(t, "a rejected pairing ends with \"Rejected on your phone.\"")
	b := newAgent(t, s)
	r := m.request(ctx, "device.pair.create", `{"role":"agent"}`)
	if r.Error != "" {
		fatalf(t, "device.pair.create: %s", safeCode(r.Error))
	}
	pid := field(t, r.Body, "pairing_id")
	p := b.pair(ctx, field(t, r.Body, "link"))
	sas := p.sas(t)
	pend := m.waitEvent(ctx, "device.pair.pending", has("pairing_id", pid), 2*time.Minute)
	if got := field(t, pend.Body, "sas"); got != sas {
		fatalf(t, "SAS: the connector shows %s, the phone %s", sas, got)
	}
	if r := m.request(ctx, "device.pair.reject", `{"pairing_id":"`+pid+`"}`); r.Error != "" {
		fatalf(t, "device.pair.reject: %s", safeCode(r.Error))
	}
	code, stderr := p.wait(t)
	if code != 1 || !strings.Contains(stderr, "Rejected on your phone.") {
		fatalf(t, "rejected pair: exit %d\n%s", code, stderr)
	}
	if st := b.status(ctx); !strings.Contains(st, "Not paired.") {
		fatalf(t, "status after the rejection:\n%s", st)
	}
}

// jsonInt returns a number member of a JSON object (0 if absent).
func jsonInt(b json.RawMessage, k string) int {
	var o map[string]json.RawMessage
	if json.Unmarshal(b, &o) != nil {
		return 0
	}
	var n int
	_ = json.Unmarshal(o[k], &n)
	return n
}
