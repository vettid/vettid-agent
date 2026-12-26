package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vettid/vettid-vault/vms/envelope"

	"github.com/vettid/vettid-agent/internal/gittransfer"
	"github.com/vettid/vettid-agent/internal/leash/request"
)

// ToolGitTransfer is leash.git_transfer (AGENT-PLAN §4.2 tools, §4.9
// "Git transfers").
const ToolGitTransfer = "leash.git_transfer"

// The bounds of a transfer's call (AGENT-PLAN §4.2 tools).
const (
	MaxGitSeconds     = 600
	DefaultGitSeconds = 600
	maxGitHave        = 16
)

// gitTransferDef is leash.git_transfer.
var gitTransferDef = toolDef{
	Name:  ToolGitTransfer,
	Title: "Fetch from or push to a git server with a field's value",
	Description: "Fetches a branch from, or pushes a commit to, a git server over https, signing in with one field's value " +
		"from the member's VettID vault; the value never enters this conversation. The connector's git never reads your " +
		"folders: commits go in and out as one bundle file. Push: make a bundle with your own git (git bundle create " +
		"<file> origin/<branch>..<branch>; for a new branch <branch> --not --remotes=origin; the whole branch for an " +
		"empty repository, or when the first form is empty or the push ends bad_bundle), then call with op push, url, " +
		"branch, id (git rev-parse <branch>) and bundle (the file's absolute path on a local drive: the file itself, not " +
		"a link, with no other name). Fetch: call with op fetch, url, " +
		"branch and have (the commits you have, e.g. git rev-parse origin/<branch>); the result names a bundle to run " +
		"git fetch <bundle> refs/heads/<branch>:refs/remotes/origin/<branch> on, or says up_to_date, and always gives " +
		"the branch's tip. url is https://<host>[:port]/<path> with a lower-case host and no user, query or trailing /. " +
		"Result: {\"op\",\"ok\",\"pushed\"?,\"up_to_date\"?,\"tip\"?,\"bundle\"?,\"error\"?,\"reason\"?}; error is one of " +
		"not_fast_forward, rejected, maybe_pushed (the server may have received the push: check the branch before " +
		"trying again), not_found, too_large, bad_bundle, bundle_not_sent (the push's bundle could not be handed to the " +
		"connector: nothing was asked or sent), bundle_missing (the fetch reached the server and changed nothing there, " +
		"but its bundle could not be handed over: fetch again), refused_objects, auth_failed, unreachable, timed_out, " +
		"git_not_protected. A push whose call was canceled may still land: check the branch before pushing again. " +
		"The member's phone may be asked first: then {\"status\":\"pending\",\"request_id\"} until " +
		"they answer, and leash.check_status gives the outcome. Only for a git entry whose ways include run; it needs " +
		"the connector installed in its own account, otherwise separate_account_required.",
	InputSchema: json.RawMessage(`{"type":"object","properties":{` +
		`"item_id":` + ulidSchema + `,` +
		`"field_id":` + fieldIDSchema + `,` +
		`"op":{"type":"string","enum":["fetch","push"]},` +
		`"url":{"type":"string","maxLength":512,"description":"https://<host>[:port]/<path>, the server's repository URL."},` +
		`"branch":{"type":"string","minLength":1,"maxLength":200,"description":"The branch, without refs/heads/."},` +
		`"id":{"type":"string","pattern":"^([0-9a-f]{40}|[0-9a-f]{64})$","description":"Push only: the commit to push."},` +
		`"bundle":{"type":"string","maxLength":1024,"description":"Push only: the bundle's absolute path."},` +
		`"have":{"type":"array","items":{"type":"string","pattern":"^([0-9a-f]{40}|[0-9a-f]{64})$"},"maxItems":16,"description":"Fetch only: commits you already have."},` +
		`"timeout_seconds":{"type":"integer","minimum":1,"maximum":600,"default":600}` +
		`},"required":["item_id","field_id","op","url","branch"],"additionalProperties":false}`),
	Annotations: annotations{Title: "Fetch from or push to a git server with a field's value", OpenWorldHint: true},
}

// GitTransfers runs the transfers of one MCP session: the service's
// (AGENT-PLAN §4.9 "Git transfers", AG14). Transfer checks git's
// installation, asks the vault (item.run with git) and, once it may,
// runs the transfer; the value never reaches this package.
type GitTransfers interface {
	// Transfer answers leash.git_transfer: the transfer's answer, or
	// pending, or an error (*request.Error: the vault's or the
	// connector's own code and §11's text).
	Transfer(ctx context.Context, c GitCall) (*GitOutcome, error)
	// Status answers leash.check_status for a transfer Transfer returned
	// pending for, when GitTransfers keeps it (known).
	Status(ctx context.Context, requestID string) (o *GitOutcome, known bool, err error)
	// Discard drops the upload ref of this session's caller if it is not
	// yet taken: a push refused before Transfer (its form, the rate
	// limit, the calls in flight) never uses its bundle.
	Discard(ctx context.Context, ref string)
}

// GitCall is a leash.git_transfer call, checked against the schema and
// the forms of VAULT-MESSAGING §10.11 "Git transfers". ID and BundleRef
// are set for a push only, Have for a fetch only; Seconds is 600 when
// absent. BundleRef is the reference the stub got when it uploaded the
// agent's bundle over the channel's file operation, in place of the
// path the agent gave (AGENT-PLAN §4.9, "The bundle's way"): the service
// never opens a member's path.
type GitCall struct {
	ItemID, FieldID string
	Op              string
	URL, Branch     string
	ID, BundleRef   string
	Have            []string
	Seconds         int
}

// GitOutcome is Pending (the vault referred it) or Answer.
type GitOutcome struct {
	Pending *RunPending
	Answer  *GitAnswer
}

// GitAnswer is a transfer's answer (AGENT-PLAN §4.2 tools).
type GitAnswer struct {
	Op       string `json:"op"`
	OK       bool   `json:"ok"`
	Pushed   string `json:"pushed,omitempty"`
	UpToDate bool   `json:"up_to_date,omitempty"`
	Tip      string `json:"tip,omitempty"`
	Bundle   string `json:"bundle,omitempty"`
	// BundleRef names a fetch's bundle in the service's answer, for the
	// stub to download; the stub puts the path it wrote in Bundle.
	BundleRef string `json:"bundle_ref,omitempty"`
	Error     string `json:"error,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// gitHere says whether this server runs transfers: only in the service
// (InService) and only with GitTransfers, which the service sets only
// when transfers are switched on.
func (s *Server) gitHere() bool { return s.o.InService && s.o.GitTransfers != nil }

// dropBundle drops the bundle a git_transfer call refused before
// Transfer named (bundle_ref, in its form), at once rather than at its
// deadline: it was uploaded for this call only. Any other call, or one
// whose reference can't be read, is left alone.
func (s *Server) dropBundle(ctx context.Context, t *tool, args json.RawMessage) {
	if t.def.Name != ToolGitTransfer || !s.gitHere() {
		return
	}
	var a struct {
		Ref json.RawMessage `json:"bundle_ref"`
	}
	var ref string
	if json.Unmarshal(args, &a) != nil || json.Unmarshal(a.Ref, &ref) != nil || !bundleRefRE.MatchString(ref) {
		return
	}
	s.o.GitTransfers.Discard(ctx, ref)
}

// checkGitTransfer is git_transfer's check before BeforeCall and
// GitTransfers (tool.check).
func checkGitTransfer(args json.RawMessage) *toolOut {
	if _, err := parseGitArgs(args); err != nil {
		return errorOut(err, time.Time{})
	}
	return nil
}

// gitTransfer answers leash.git_transfer.
func (s *Server) gitTransfer(ctx context.Context, args json.RawMessage) *toolOut {
	if !s.gitHere() {
		return errorOut(SeparateAccountRequired(), time.Time{})
	}
	c, err := parseGitArgs(args)
	if err != nil {
		return errorOut(err, time.Time{})
	}
	return s.gitOutcomeOut(s.o.GitTransfers.Transfer(ctx, c))
}

// badGit is bad_request with the rule a field broke.
func badGit(what string) error {
	return &request.Error{Code: "bad_request", Text: "The request is not valid: " + what + "."}
}

// parseGitArgs reads git_transfer's arguments: one object of the
// schema's members, each once and never null; item_id a ULID, field_id a
// field id; op fetch or push; url and branch in the vault's forms
// (gittransfer.CheckURL, CheckBranch); id and bundle_ref (the stub's
// reference) required for a push and refused for a fetch, and bundle (a
// path) refused always: the stub puts bundle_ref in its place; have (0
// to 16 commit ids, each once) for a fetch only; timeout_seconds 1 to
// 600. A form problem names its rule.
func parseGitArgs(args json.RawMessage) (GitCall, error) {
	if !utf8.Valid(args) || loneSurrogate(args) {
		return GitCall{}, badGit("the arguments are not valid UTF-8")
	}
	var a struct {
		ItemID  *string   `json:"item_id"`
		FieldID *string   `json:"field_id"`
		Op      *string   `json:"op"`
		URL     *string   `json:"url"`
		Branch  *string   `json:"branch"`
		ID      *string   `json:"id"`
		Bundle  *string   `json:"bundle"`
		Ref     *string   `json:"bundle_ref"`
		Have    *[]string `json:"have"`
		Seconds *int      `json:"timeout_seconds"`
	}
	if !decodeArgs(args, &a, "item_id", "field_id", "op", "url", "branch", "id", "bundle", "bundle_ref", "have", "timeout_seconds") ||
		a.ItemID == nil || a.FieldID == nil || a.Op == nil || a.URL == nil || a.Branch == nil {
		return GitCall{}, &request.Error{Code: "bad_request", Text: TextBadArguments}
	}
	c := GitCall{ItemID: *a.ItemID, FieldID: *a.FieldID, Op: *a.Op, URL: *a.URL, Branch: *a.Branch, Seconds: DefaultGitSeconds}
	if !envelope.ValidULID(c.ItemID) || !fieldIDRE.MatchString(c.FieldID) {
		return GitCall{}, &request.Error{Code: "bad_request", Text: TextBadArguments}
	}
	if _, err := gittransfer.CheckURL(c.URL); err != nil {
		return GitCall{}, badGit(formRule(err))
	}
	if err := gittransfer.CheckBranch(c.Branch); err != nil {
		return GitCall{}, badGit(formRule(err))
	}
	switch c.Op {
	case "push":
		if a.ID == nil || a.Bundle == nil && a.Ref == nil {
			return GitCall{}, badGit("a push needs id and bundle")
		}
		if a.Have != nil {
			return GitCall{}, badGit("have is for a fetch only")
		}
		if err := gittransfer.CheckID(*a.ID); err != nil {
			return GitCall{}, badGit(formRule(err))
		}
		if a.Bundle != nil {
			// The path is the stub's to read; one reaching the service
			// came past it (a program of the member's speaking to the
			// channel itself), and the service never opens it, whatever
			// its form.
			return GitCall{}, badGit("bundle: the connector's stub reads the bundle; this call did not come through it")
		}
		if !bundleRefRE.MatchString(*a.Ref) {
			return GitCall{}, badGit("bundle_ref: the stub's reference")
		}
		c.ID, c.BundleRef = *a.ID, *a.Ref
	case "fetch":
		if a.ID != nil || a.Bundle != nil || a.Ref != nil {
			return GitCall{}, badGit("id and bundle are for a push only")
		}
		if a.Have != nil {
			if len(*a.Have) > maxGitHave {
				return GitCall{}, badGit("have: at most 16")
			}
			seen := map[string]bool{}
			for _, h := range *a.Have {
				if err := gittransfer.CheckID(h); err != nil {
					return GitCall{}, badGit(formRule(err))
				}
				if seen[h] {
					return GitCall{}, badGit("have: each commit once")
				}
				seen[h] = true
			}
			c.Have = append([]string(nil), (*a.Have)...)
		}
	default:
		return GitCall{}, badGit("op: fetch or push")
	}
	if a.Seconds != nil {
		if *a.Seconds < 1 || *a.Seconds > MaxGitSeconds {
			return GitCall{}, badGit("timeout_seconds: 1 to 600")
		}
		c.Seconds = *a.Seconds
	}
	return c, nil
}

// bundleRefRE is the form of the file operation's references (128 bits
// in lower-case hex).
var bundleRefRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// formRule is the rule in a gittransfer form error: "url: needs a path".
func formRule(err error) string {
	if !errors.Is(err, gittransfer.ErrForm) {
		return "the form"
	}
	_, rule, _ := strings.Cut(err.Error(), gittransfer.ErrForm.Error()+": ")
	return rule
}

// gitOutcomeOut is a transfer's outcome as the tool's (or
// check_status's) result: pending, the answer, or an error.
func (s *Server) gitOutcomeOut(o *GitOutcome, err error) *toolOut {
	switch {
	case err != nil:
		return errorOut(err, s.o.Now())
	case o == nil || (o.Pending == nil) == (o.Answer == nil):
		return errorOut(nil, s.o.Now())
	case o.Pending != nil:
		return pendingOut(&request.Outcome{Pending: true, RequestID: o.Pending.RequestID, Waiting: o.Pending.Waiting, Text: o.Pending.Text})
	}
	return gitAnswerOut(o.Answer)
}

func gitAnswerOut(a *GitAnswer) *toolOut {
	body, err := json.Marshal(a)
	if err != nil {
		return errorOut(nil, time.Time{})
	}
	code := "ok"
	if !a.OK {
		code = a.Error
	}
	return &toolOut{body: body, logCode: code}
}
