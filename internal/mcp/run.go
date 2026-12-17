package mcp

import (
	"context"
	"encoding/json"
	"time"
)

// runNameSchema is the rule for a variable's name (AGENT-PLAN §4.9
// "The environment"; VAULT-MESSAGING §10.11 item.run). The names the rule
// also refuses (the minimal set, loader and code-loading names) are
// checked by the connector, not the schema.
const runNameSchema = `{"type":"string","pattern":"^[A-Z_][A-Z0-9_]{0,63}$"}`

// runWithSecretDef is leash.run_with_secret (AGENT-PLAN §4.1, §4.9 "Run").
// Its input is the spec's, less inputs and output, which come with the
// copy-back.
var runWithSecretDef = toolDef{
	Name:  ToolRunWithSecret,
	Title: "Run a program with a field's value",
	Description: "Runs one program with one field's value from the member's VettID vault, given to that program only: in the " +
		"environment variable name (how \"env\"), written to its standard input (how \"stdin\"), or in an owner-only file " +
		"whose path is in the variable name and replaces each argument that is exactly {secret_file} (how \"file\"). The " +
		"value never enters this conversation: use leash.execute_action where it suffices, then this, and " +
		"leash.request_secret only as the last resort. argv[0] is an absolute path, or a bare name looked up on the " +
		"connector's fixed search path only; no shell is involved unless argv[0] is one. Only for an item whose ways " +
		"(leash.list_available) include run, with a program the item allows; the member's phone may be asked first, and " +
		"shows the program, every argument, the folder and how the value is passed. The program gets a minimal " +
		"environment plus env. It is ended after timeout_seconds (1 to 600, default 60). Result: " +
		"{\"status\":\"ok\",\"exit_code\",\"timed_out\",\"stdout\",\"stderr\",\"truncated\",\"redacted\"}: standard output and " +
		"standard error are each read up to 1 MiB, every occurrence of the value and of its common encodings is replaced " +
		"with [REDACTED] (redacted counts them), and each is cut to 64 KiB (truncated says something was left out). Or " +
		"{\"status\":\"pending\",\"request_id\"} or the error vault_unreachable with a request_id, as for " +
		"leash.request_secret. Runs need the connector installed in its own account; otherwise the error is " +
		"separate_account_required.",
	InputSchema: json.RawMessage(`{"type":"object","properties":{` +
		`"item_id":` + ulidSchema + `,` +
		`"field_id":` + fieldIDSchema + `,` +
		`"argv":{"type":"array","items":{"type":"string","maxLength":4096},"minItems":1,"maxItems":64,` +
		`"description":"The program and its arguments: argv[0] an absolute path or a bare name; at most 4096 bytes each and 32768 in all."},` +
		`"cwd":{"type":"string","description":"The working folder, an absolute path the item's folders allow; the run's own folder if absent."},` +
		`"how":{"type":"string","enum":["env","stdin","file"],"description":"How the value is given to the program."},` +
		`"name":` + runNameSchema[:len(runNameSchema)-1] + `,"description":"The variable for how env or file; not with stdin."},` +
		`"env":{"type":"object","maxProperties":32,"propertyNames":` + runNameSchema + `,` +
		`"additionalProperties":{"type":"string","maxLength":4096},` +
		`"description":"More variables for the program, each one the item allows for this program."},` +
		`"timeout_seconds":{"type":"integer","minimum":1,"maximum":600,"default":60}` +
		`},"required":["item_id","field_id","argv","how"],"additionalProperties":false}`),
	Annotations: annotations{Title: "Run a program with a field's value", OpenWorldHint: true},
}

// runWithSecret answers leash.run_with_secret outside the service: runs
// need the separate-account mode (AGENT-PLAN AG14, §4.9 "Only there"),
// and a connector never runs a program in its own process. Nothing is
// sent to the vault.
func (s *Server) runWithSecret(context.Context, json.RawMessage) *toolOut {
	return errorOut(SeparateAccountRequired(), time.Time{})
}
