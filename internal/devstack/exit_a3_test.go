//go:build devstack

package devstack

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// TEST-ONLY item values.
const (
	askValue  = "devstack-ask-value"
	autoValue = "devstack-auto-value"
	hmacKey   = "devstack-hmac-key"
	critValue = "devstack-critical-value"
)

func itemContent(name, value string) string {
	b, _ := json.Marshal(map[string]any{"name": name, "fields": []map[string]string{{"label": "Key", "kind": "password", "value": value}}})
	return string(b)
}

// catalogIDs returns the item ids of a leash.list_available result.
func catalogIDs(t *testing.T, out map[string]any) []string {
	t.Helper()
	items, ok := out["items"].([]any)
	if !ok {
		fatalf(t, "list_available: %s", maskedAny(out))
	}
	var ids []string
	for _, it := range items {
		m, _ := it.(map[string]any)
		id, _ := m["item_id"].(string)
		ids = append(ids, id)
	}
	return ids
}

// itemValue returns the value of the field labelled "Key", and its id,
// from a leash.request_secret result.
func itemValue(t *testing.T, out map[string]any) (value, fieldID string) {
	t.Helper()
	item, _ := out["item"].(map[string]any)
	fields, _ := item["fields"].([]any)
	for _, f := range fields {
		m, _ := f.(map[string]any)
		if m["label"] == "Key" {
			v, _ := m["value"].(string)
			id, _ := m["field_id"].(string)
			return v, id
		}
	}
	fatalf(t, "request_secret: no Key field: %s", maskedAny(out))
	return "", ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// pastCooldown waits out the vault's refusal cooldown for the agent's
// items scope after one refusal (VAULT-MESSAGING §10.11: 1 s after the
// first refusal; an allowed request clears it).
func pastCooldown() { time.Sleep(1500 * time.Millisecond) }

// itemWays returns the ways leash.list_available shows for item.
func itemWays(out map[string]any, item string) []string {
	items, _ := out["items"].([]any)
	for _, it := range items {
		m, _ := it.(map[string]any)
		if m["item_id"] != item {
			continue
		}
		raw, _ := m["ways"].([]any)
		ways := []string{}
		for _, w := range raw {
			s, _ := w.(string)
			ways = append(ways, s)
		}
		return ways
	}
	return nil
}

// hmacOf is the base64 HMAC-SHA-256 of data under key, as execute_action
// returns it.
func hmacOf(key, data string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// reveal turns on "May be shown to agents" for item, as the member does on
// the phone (VAULT-MESSAGING §10.11 "Migration"): a widening, so within
// the credential's unlock window.
func (m *Member) reveal(ctx context.Context, dev, item string) {
	m.unlock(ctx)
	m.must(ctx, "leash", "reveal", "-agent", dev, "-item", item)
}

// approved makes the tool call, which the vault refers to the member,
// approves it on the app, and returns the result: the call's own, or
// leash.check_status's when the call answered pending first.
func (m *Member) approved(ctx context.Context, t *testing.T, c *MCP, dev, tool string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	type result struct {
		out   map[string]any
		isErr bool
	}
	done := make(chan result, 1)
	go func() {
		o, e := c.call(ctx, tool, args)
		done <- result{o, e}
	}()
	ap := m.waitEvent(ctx, "approval.pending", has("device_id", dev), 2*time.Minute)
	m.obj(ctx, "approval", "decide", "-id", field(t, ap.Body, "approval_id"), "-approve=true")
	var r result
	select { // the call's goroutine may have failed the test and sent nothing
	case r = <-done:
	case <-time.After(6 * time.Minute):
		fatalf(t, "%s: no tool result 6 minutes after the approval", tool)
	case <-ctx.Done():
		fatal(t, ctx.Err())
	}
	out, isErr := r.out, r.isErr
	logf(t, "%s: the referred request was approved (tool result: %s)", tool, map[bool]string{true: "pending, then leash.check_status", false: "at once"}[code(out) == "pending"])
	if !isErr && code(out) == "pending" {
		rid, _ := out["request_id"].(string)
		for range 60 {
			out, isErr = c.call(ctx, "leash.check_status", map[string]any{"request_id": rid})
			if code(out) != "pending" {
				break
			}
			time.Sleep(time.Second)
		}
	}
	return out, isErr
}

// readApproved reads item's value with leash.request_secret, approved on
// the app (every reveal is referred, §10.11).
func (m *Member) readApproved(ctx context.Context, t *testing.T, c *MCP, dev, item string) string {
	t.Helper()
	out, isErr := m.approved(ctx, t, c, dev, "leash.request_secret", map[string]any{"item_id": item})
	if isErr {
		fatalf(t, "request_secret %s, approved: %v", item, code(out))
	}
	v, _ := itemValue(t, out)
	return v
}

// a3Setup is a paired connector with a test vault, an access session of
// an hour, and the MCP session.
type a3Setup struct {
	m   *Member
	a   *Agent
	dev string
	c   *MCP
}

func setupA3(ctx context.Context, t *testing.T, s *Stack) *a3Setup {
	t.Helper()
	m := newMember(ctx, t, s)
	a, dev := pairAgent(ctx, t, s, m, 3600)
	c := a.mcp(ctx)
	c.waitInfo(ctx, "active", func(in map[string]any) bool { return in["access_session"] == "active" }, time.Minute)
	return &a3Setup{m: m, a: a, dev: dev, c: c}
}

// TestExitA3 is AGENT-PLAN §6 A3's exit test, with vaultctl as the app,
// except its last step (the hold), which is TestExitA3Hold.
func TestExitA3(t *testing.T) {
	s := devStack(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	x := setupA3(ctx, t, s)
	m, c, dev := x.m, x.c, x.dev

	ask := m.putItem(ctx, "secret", "agent-ask", itemContent("ask item", askValue))
	auto := m.putItem(ctx, "secret", "agent-auto", itemContent("auto item", autoValue))
	use := m.putItem(ctx, "secret", "agent-use", itemContent("hmac item", hmacKey))
	crit := m.putItem(ctx, "critical", "agent-ask,agent-auto,agent-use", itemContent("critical item", critValue))

	logln(t, "an ask rule: list_available is empty until the member approves the item")
	m.unlock(ctx)
	rule := m.obj(ctx, "share", "set", "-agent", dev, "-tags", "agent-ask", "-mode", "ask")
	askRule := str(t, rule, "rule_id")
	out, isErr := c.call(ctx, "leash.list_available", nil)
	if isErr || len(catalogIDs(t, out)) != 0 {
		fatalf(t, "list_available before the approval: %s", maskedAny(out))
	}
	pend := m.obj(ctx, "share", "pending", "-agent", dev)
	if b, _ := json.Marshal(pend); !strings.Contains(string(b), ask) || strings.Contains(string(b), crit) {
		fatalf(t, "share pending: %s", b)
	}
	m.must(ctx, "share", "decide", "-rule", askRule, "-items", ask)
	out, isErr = c.call(ctx, "leash.list_available", nil)
	if ids := catalogIDs(t, out); isErr || !contains(ids, ask) || contains(ids, crit) || len(ids) != 1 {
		fatalf(t, "list_available after the approval: %s", maskedAny(out))
	}
	logln(t, "an item without reveal is refused way_not_allowed, with its ways (VAULT-MESSAGING §10.11, 0.42.0)")
	out, isErr = c.call(ctx, "leash.request_secret", map[string]any{"item_id": ask})
	if ways, _ := out["ways"].([]any); !isErr || code(out) != "way_not_allowed" || len(ways) != 1 || ways[0] != "use" {
		fatalf(t, "request_secret without reveal: %s", maskedAny(out))
	}
	pastCooldown()
	logln(t, "with reveal on, request_secret is referred every time and returns the value once approved")
	m.reveal(ctx, dev, ask)
	out, isErr = c.call(ctx, "leash.list_available", nil)
	if w := itemWays(out, ask); isErr || !slices.Equal(w, []string{"use", "reveal"}) {
		fatalf(t, "list_available after the reveal: ways %v (%s)", w, maskedAny(out))
	}
	if v := m.readApproved(ctx, t, c, dev, ask); v != askValue {
		fatalf(t, "request_secret (ask rule, revealed, approved): not the item's value (%d bytes)", len(v))
	}
	pastCooldown()

	logln(t, "an auto rule within its limits answers at once; past per_hour the request is referred and approved")
	logln(t, "(through execute_action, the item's use: a reveal is referred whatever the rule, §10.11)")
	m.unlock(ctx)
	rule = m.obj(ctx, "share", "set", "-agent", dev, "-tags", "agent-auto", "-mode", "auto", "-per-hour", "2", "-per-day", "50")
	autoRule := str(t, rule, "rule_id")
	data := "devstack data to sign"
	autoArgs := map[string]any{"item_id": auto, "field_id": m.fieldID(ctx, auto, "Key"), "data": data}
	autoMAC := hmacOf(autoValue, data)
	for i := range 2 {
		start := time.Now()
		out, isErr = c.call(ctx, "leash.execute_action", autoArgs)
		if isErr || out["result"] != autoMAC {
			fatalf(t, "execute_action (auto rule) %d: %s", i, maskedAny(out))
		}
		if d := time.Since(start); d > 15*time.Second {
			errorf(t, "execute_action (auto rule) %d took %v", i, d)
		}
	}
	out, isErr = m.approved(ctx, t, c, dev, "leash.execute_action", autoArgs)
	if isErr || out["result"] != autoMAC {
		fatalf(t, "execute_action past per_hour, approved: %s", maskedAny(out))
	}

	logln(t, "execute_action returns the HMAC the test computes")
	m.unlock(ctx)
	m.obj(ctx, "share", "set", "-agent", dev, "-tags", "agent-use", "-mode", "auto")
	out, isErr = c.call(ctx, "leash.execute_action", map[string]any{"item_id": use, "field_id": m.fieldID(ctx, use, "Key"), "data": data})
	if want := hmacOf(hmacKey, data); isErr || out["result"] != want {
		fatalf(t, "execute_action: %s, want result %s", maskedAny(out), want)
	}
	logln(t, "a reveal under an auto rule with no limits is referred too (every reveal is, §10.11)")
	m.reveal(ctx, dev, use)
	if v := m.readApproved(ctx, t, c, dev, use); v != hmacKey {
		fatalf(t, "request_secret (auto rule, revealed, approved): not the item's value (%d bytes)", len(v))
	}

	logln(t, "a critical item is never listed or readable")
	out, isErr = c.call(ctx, "leash.list_available", nil)
	if ids := catalogIDs(t, out); isErr || contains(ids, crit) || !contains(ids, ask) || !contains(ids, auto) || !contains(ids, use) {
		fatalf(t, "list_available: %s", maskedAny(out))
	}
	out, isErr = c.call(ctx, "leash.request_secret", map[string]any{"item_id": crit})
	if !isErr || code(out) != "forbidden" {
		fatalf(t, "request_secret (critical): %s", maskedAny(out))
	}
	pastCooldown()
	// The critical item's own field: forbidden comes from the critical
	// rule, not from a field of another item.
	out, isErr = c.call(ctx, "leash.execute_action", map[string]any{"item_id": crit, "field_id": m.fieldID(ctx, crit, "Key"), "data": data})
	if !isErr || code(out) != "forbidden" {
		fatalf(t, "execute_action (critical): %s", maskedAny(out))
	}
	pastCooldown()
	pastCooldown()

	logln(t, "revoking a rule stops reads at once")
	m.must(ctx, "leash", "revoke", "-id", autoRule)
	out, isErr = c.call(ctx, "leash.execute_action", autoArgs)
	if !isErr || code(out) != "forbidden" {
		fatalf(t, "execute_action after the revocation: %s", maskedAny(out))
	}

	logln(t, "a loop of refused requests suspends the connector; connection_info shows it")
	suspended, calls := false, 0
	for i := 0; i < 60 && !suspended; i++ {
		calls++
		out, _ = c.call(ctx, "leash.execute_action", autoArgs)
		switch code(out) {
		case "forbidden":
		case "suspended":
			suspended = true
		default:
			fatalf(t, "refused request %d: %s", i, maskedAny(out))
		}
		if !suspended && i >= 30 {
			time.Sleep(time.Second)
		}
	}
	in := c.waitInfo(ctx, "suspended", func(in map[string]any) bool { return in["suspended"] == true }, time.Minute)
	logf(t, "suspended after %d refused calls; connection_info: suspended=%v", calls, in["suspended"])
	out, isErr = c.call(ctx, "leash.request_secret", map[string]any{"item_id": ask})
	if !isErr || code(out) != "suspended" {
		fatalf(t, "request_secret while suspended: %s", maskedAny(out))
	}

	logln(t, "leash.agent.resume restores it")
	m.must(ctx, "leash", "resume", "-agent", dev)
	c.waitInfo(ctx, "resumed", func(in map[string]any) bool { return in["suspended"] == false }, time.Minute)
	if v := m.readApproved(ctx, t, c, dev, ask); v != askValue {
		fatalf(t, "request_secret after the resume: not the item's value (%d bytes)", len(v))
	}

	logln(t, "unlink: the connector wipes itself")
	if r := m.request(ctx, "device.unlink", `{"device_id":"`+dev+`"}`); r.Error != "" {
		fatalf(t, "device.unlink: %s", safeCode(r.Error))
	}
	if code := waitExit(t, c); code != 1 {
		errorf(t, "mcp exit code after the unlink: %d, want 1", code)
	}
	x.a.assertWiped()
}

// waitExit waits for the connector to stop after an unlink and returns
// its exit code.
func waitExit(t *testing.T, c *MCP) int {
	t.Helper()
	end := time.Now().Add(2 * time.Minute)
	for !strings.Contains(c.Stderr.String(), "This agent was removed from your vault.") {
		if time.Now().After(end) {
			fatalf(t, "no unlink notice:\n%s", c.Stderr)
		}
		time.Sleep(time.Second)
	}
	return c.close()
}

// envHold enables TestExitA3Hold, which takes over an hour.
const envHold = "VETTID_DEVSTACK_HOLD"

// TestExitA3Hold is the last step of AGENT-PLAN §6 A3's exit test: the
// hold gives owner_check_required. The dev stack has no clock to move for
// the owner check (vettid-vault README, "Not reachable quickly: a held
// vault"): the shortest interval is one hour, so this test waits for the
// real deadline and takes over an hour. It runs only with
// VETTID_DEVSTACK_HOLD=1 (`make devstack-hold-test`), never in `make
// devstack-test`.
func TestExitA3Hold(t *testing.T) {
	if os.Getenv(envHold) != "1" {
		skip(t, "takes over an hour; set "+envHold+"=1 (make devstack-hold-test)")
	}
	s := devStack(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Minute)
	defer cancel()
	m := newMember(ctx, t, s)

	logln(t, "the owner check interval set to one hour (the shortest), and a check done now")
	st := m.obj(ctx, "settings", "get")
	var version uint64
	if err := json.Unmarshal(st["version"], &version); err != nil {
		fatalf(t, "settings get: no version (an object of %d members)", len(st))
	}
	m.obj(ctx, "settings", "set", fmt.Sprint(version), `{"owner_check.interval_seconds":3600}`)
	oc := m.obj(ctx, "owner-check")
	deadline, err := time.Parse(time.RFC3339, str(t, oc, "deadline"))
	if err != nil {
		fatal(t, err)
	}
	var hold bool
	_ = json.Unmarshal(oc["hold"], &hold)
	logf(t, "owner check deadline %s (hold %v)", deadline.Format(time.RFC3339), hold)
	if !hold {
		fatalf(t, "the owner check does not hold the vault: %v", oc)
	}

	a, dev := pairAgent(ctx, t, s, m, 86400)
	c := a.mcp(ctx)
	c.waitInfo(ctx, "active", func(in map[string]any) bool { return in["access_session"] == "active" }, time.Minute)
	m.unlock(ctx)
	item := m.putItem(ctx, "secret", "agent-hold", itemContent("hold item", askValue))
	m.obj(ctx, "share", "set", "-agent", dev, "-tags", "agent-hold", "-mode", "auto")
	holdArgs := map[string]any{"item_id": item, "field_id": m.fieldID(ctx, item, "Key"), "data": "devstack hold"}
	out, isErr := c.call(ctx, "leash.execute_action", holdArgs)
	if isErr || out["result"] != hmacOf(askValue, "devstack hold") {
		fatalf(t, "execute_action before the deadline: %s", maskedAny(out))
	}

	wait := time.Until(deadline) + time.Minute
	logf(t, "waiting %v for the deadline", wait.Round(time.Second))
	select {
	case <-time.After(wait):
	case <-ctx.Done():
		fatal(t, ctx.Err())
	}
	end := time.Now().Add(20 * time.Minute)
	for {
		out, _ = c.call(ctx, "leash.execute_action", holdArgs)
		if code(out) == "owner_check_required" {
			break
		}
		// The error's message and request_id (never a result): its
		// causes share the code vault_unreachable, and a request_id says
		// the request was sent and went unanswered.
		logf(t, "execute_action past the deadline: %s %q request_id %v", code(out), out["message"], out["request_id"])
		if time.Now().After(end) {
			fatalf(t, "no owner_check_required 20 minutes past the deadline: %s\nthe connector's log:\n%s", code(out), c.Stderr)
		}
		time.Sleep(time.Minute)
	}
	logln(t, "the held vault gives owner_check_required")
	if code := c.close(); code != 0 {
		errorf(t, "mcp exit code: %d", code)
	}
}
