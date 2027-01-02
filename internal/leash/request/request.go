// Package request makes the agent's LEASH requests to the vault
// (AGENT-PLAN §2 AG5, AG9, §4.1, §4.4, §6 A3.2; VAULT-MESSAGING §6.8,
// §8.1, §8.2, §8.6, §10.11): agent.request with op `catalog`,
// `item.get`, `item.use` and `item.run`, for the MCP tools
// (leash.list_available, leash.request_secret, leash.execute_action,
// leash.run_with_secret and leash.check_status).
//
// A request runs in a goroutine of its own. The tool call that made it
// waits up to Options.Wait (AG9: 20 s) and then returns a pending
// outcome with the request's id, while the goroutine keeps waiting for
// the vault: up to Options.Attempt for an answer, or, once the vault
// said with approval.waiting that it holds the request for the member's
// approval, until that approval's `exp` plus Options.Grace (§4.4). A
// request that got no answer by then is sent again under the same inner
// id, at most twice (§8.6), so that the vault answers it from its
// dedupe (§8.2) and never executes it twice. Any answer is final: a
// request answered `forbidden`, `denied` or `approval_timeout` (or any
// other code) is never sent again (AGENT-PLAN §4.1, §4.7).
//
// The vault answers a retransmission from its dedupe with a copy of the
// answer that leaves out the secret value (VAULT-MESSAGING 0.92.0 §8.2,
// §10.11; AGENT-PLAN 0.1.14 §4.3): it carries "withheld": true, and its
// fields have no `value`. Such a copy is never taken for an empty item:
// the request is asked again once, as a new request under a new inner id
// (counted, decided and referred by the vault like any other), and keeps
// the id the tool call returned for leash.check_status. Nothing is asked
// again for a request whose tool call ended without its id, or while the
// vault is known to be held.
//
// Results are kept in memory only, for Options.Keep (AG9: 10 minutes)
// after the answer, and returned once: a result handed to a caller is
// no longer kept here. Nothing of a request is written to the state
// file. Item values are kept as their JSON text in byte slices that
// Result.Wipe zeroes; the vault's response body is zeroed once it is
// parsed; the request's body is zeroed when the request ends, and each
// copy of it handed to the connection once the connection is done with
// it (a copy whose send was cancelled is left to the garbage
// collector); and a result that is not collected is zeroed when it is
// dropped. Logs carry the op, the request id and the error code, never
// a body, an item value or a name.
package request

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// The ops of agent.request (VAULT-MESSAGING §10.11).
const (
	OpCatalog = "catalog"
	OpGet     = "item.get"
	OpUse     = "item.use"
)

// Bounds of agent.request (VAULT-MESSAGING §10.11; VAULT-ITEMS limits
// as the vault checks them).
const (
	MaxFields  = 64
	MaxUseData = 16384
	// Retransmissions: an application retry reuses the inner id, at
	// most twice (VAULT-MESSAGING §8.6).
	Retransmissions = 2
	// AskAgain is how many new requests a request makes after answers
	// that withheld the value (§8.2; chosen; not in the spec): each one
	// may ask the member again, so one, and then ErrWithheld.
	AskAgain = 1
	// ApprovalTTL is how long the vault holds a request (§6.8); an
	// approval.waiting `exp` further ahead than this (plus a minute of
	// clock skew) is read as this.
	ApprovalTTL = 5 * time.Minute
)

// Defaults of Options.
const (
	DefaultWait       = 20 * time.Second // AG9
	DefaultAttempt    = access.RequestTimeout
	DefaultGrace      = 30 * time.Second // AGENT-PLAN §4.4
	DefaultKeep       = 10 * time.Minute // AG9
	DefaultRetryPause = 2 * time.Second
	DefaultMaxPending = 32
)

// Texts (AGENT-PLAN §11 where it drafts one; the others are chosen).
const (
	TextWaiting = "Waiting for your approval on your phone. Check again with leash.check_status."
	// TextRunPending is a pending run's text, in its tool's answer and
	// in leash.check_status: a run approved after its tool call ended
	// starts on its own, also once the stub's session has ended, unless
	// first the connector's service stops, a pair or forget takes its
	// place, whatever its outcome, or the vault connection stops for good
	// (A3.8b part 4);
	// TextRunStarting is such a run's while its start is not confirmed,
	// TextRunRunning a started run's that has not ended (chosen; not in
	// the spec).
	TextRunPending     = "Your vault has not answered this run yet; it may be asking your phone. Once it is approved, the run starts on its own, even if this session has ended: check its result with leash.check_status. If the connector's service stops first, or a pair or forget is made, or the connection to your vault ends, the run does not start."
	TextRunRunning     = "The run has started and has not finished yet. Check again with leash.check_status."
	TextRunStarting    = "Your vault answered, and the run is being started. Check again with leash.check_status."
	TextInFlight       = "Your vault has not answered yet. Check again with leash.check_status."
	TextDenied         = "Declined on your phone."
	TextForbidden      = "Your vault does not allow this agent to do that. You can change its permissions on your phone."
	TextSuspended      = "Your vault paused this agent after repeated refused requests. You can resume it on your phone."
	TextTimeout        = "Your phone did not answer in time, and the request was dropped. Make it again if you still need it."
	TextExpired        = "No result is kept for this request: a result is returned once and kept at most 10 minutes, and none survives a restart of the connector. Make the request again."
	TextSession        = "Your access session ended before your vault ran this request. Try again."
	TextNotFound       = "That item has no such field, or the field cannot be used this way."
	TextLimit          = "Too many requests are waiting for approval on your phone. Try again after you answer them."
	TextTooMany        = "Too many requests are waiting for your vault. Check their status, or try again later."
	TextProtocol       = "Your vault's answer could not be read."
	TextStopped        = "The connection to your vault has stopped."
	TextSuperseded     = "Another copy of this request took its place, so its answer cannot be returned here. Make the request again if you still need it."
	TextApprovalPassed = "The time to approve this request on your phone has passed; waiting for your vault's final answer. Check again with leash.check_status."
	TextWithheld       = "Your vault handled this request, but its answer with the value was lost on the way, and asking again went the same way. Make the request again."

	// TextMaybeDone follows vaultconn.TextRefused for a request that had
	// been sent before the refusal.
	TextMaybeDone = "This request may already have been carried out before the refusal: check before you make it again."
)

// Error is a request's outcome other than a result, with a stable code
// (AGENT-PLAN §4.1: the vault's error code, or the connector's own).
type Error struct {
	Code string
	Text string
	// RequestID is set when the request is still in flight (the vault
	// has not answered yet, AGENT-PLAN §4.4): check it again later.
	RequestID string
	// Until, from internal/access: when a new access request may be sent.
	Until time.Time
	// Ways, for way_not_allowed (VAULT-MESSAGING §10.11, 0.42.0): the
	// ways the item allows this agent, as the vault sent them.
	Ways []string
	// Names, for env_not_allowed (VAULT-MESSAGING 0.85.3): the variables
	// the vault refused. Where, for cwd_not_allowed (0.93.0): "cwd",
	// "input" or "output".
	Names []string
	Where string
	// local: made by this connector (no answer, the link or the access
	// check), never an error the vault sent, whatever its code.
	local bool
}

func (e *Error) Error() string { return e.Text }

// Local reports whether e was made by this connector rather than sent
// by the vault: a vault may send any code, vault_unreachable included.
func (e *Error) Local() bool { return e != nil && e.local }

// LocalUnreachable reports whether err is this connector's own
// vault_unreachable (the vault silent, the link gone, or the access
// check unable to reach it), not one the vault sent.
func LocalUnreachable(err error) bool {
	var re *Error
	return errors.As(err, &re) && re.Local() && re.Code == ErrUnreachable.Code
}

// Is matches by code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// Sentinels for errors.Is.
var (
	ErrDenied      = &Error{Code: "denied", Text: TextDenied}
	ErrForbidden   = &Error{Code: "forbidden", Text: TextForbidden}
	ErrSuspended   = &Error{Code: "suspended", Text: TextSuspended}
	ErrTimeout     = &Error{Code: "approval_timeout", Text: TextTimeout}
	ErrExpired     = &Error{Code: "expired", Text: TextExpired}
	ErrOwnerCheck  = &Error{Code: access.ErrOwnerCheck.Code, Text: access.ErrOwnerCheck.Text}
	ErrUnreachable = &Error{Code: access.ErrUnreachable.Code, Text: access.ErrUnreachable.Text, local: true}
	ErrClockWrong  = &Error{Code: access.ErrClockWrong.Code, Text: access.ErrClockWrong.Text, local: true}
	ErrSession     = &Error{Code: "session_required", Text: TextSession}
	ErrNotFound    = &Error{Code: "not_found", Text: TextNotFound}
	ErrLimit       = &Error{Code: "limit", Text: TextLimit}
	ErrTooMany     = &Error{Code: "rate_limited_local", Text: TextTooMany}
	ErrProtocol    = &Error{Code: "protocol_error", Text: TextProtocol}
	ErrStopped     = &Error{Code: "vault_unreachable", Text: TextStopped, local: true}
	ErrRefused     = &Error{Code: "refused", Text: vaultconn.TextRefused}
	ErrRenewing    = &Error{Code: access.ErrRenewing.Code, Text: access.ErrRenewing.Text, local: true}
	ErrSuperseded  = &Error{Code: "superseded", Text: TextSuperseded}
	ErrWithheld    = &Error{Code: "withheld", Text: TextWithheld}

	// ErrRefusedMaybeDone is ErrRefused (same code) for a request that had
	// been sent, or whose deposit got no answer, before the refusal.
	ErrRefusedMaybeDone = &Error{Code: "refused", Text: vaultconn.TextRefused + " " + TextMaybeDone}

	// ErrRunNotStarted is a run approved on the phone after its tool call
	// returned: this build cannot start it then (A3.8b part 4 will), so
	// its value is zeroed on arrival and nothing is run. ErrRunLate is the
	// same for a run whose value came late without a referral (a slow
	// vault). (chosen; not in the spec)
	ErrRunNotStarted = &Error{Code: "run_not_started", Text: TextRunNotStarted}
	ErrRunLate       = &Error{Code: "run_not_started", Text: TextRunLate}
	// ErrRunHandedOn is what Status keeps for a run whose late outcome
	// went to its run (RunRequest.Late), whose own answers are given
	// apart (chosen; not in the spec): a backstop, never its answer.
	ErrRunHandedOn = &Error{Code: "internal_error", Text: "This run's result is kept by the run itself. Check again with leash.check_status."}
)

// TextRunNotStarted and TextRunLate answer ErrRunNotStarted and
// ErrRunLate (chosen; not in the spec).
const (
	TextRunNotStarted = "Your phone approved the run, but this version of the connector cannot start a run after an approval yet. Nothing was run."
	TextRunLate       = "Your vault's answer came after this call ended, so nothing was run. Try again."
)

// Conn is what this package uses of *vaultconn.Conn.
type Conn interface {
	NewID() (string, error)
	RequestWithID(ctx context.Context, id, typ string, body json.RawMessage) (*vaultconn.Response, error)
	// LastContact is when a message from the vault was last received
	// (zero: none yet).
	LastContact() time.Time
	// ClockSuspect reports whether the relay last refused this agent's
	// timestamps, with nothing succeeding since.
	ClockSuspect() bool
}

// Access is what this package uses of *access.Manager.
type Access interface {
	Ensure(ctx context.Context) error
	Snapshot() pairing.Access
	OnAnswer(code string, sentWith pairing.Access)
	// Held reports whether the vault was last seen held (AGENT-PLAN
	// §4.4): then nothing is asked again.
	Held() bool
	// Verify, after a resume or a clock jump, checks the access session
	// with the vault (vault.status) before a request is asked again; it
	// never asks for a session, so nothing reaches the member's phone.
	Verify(ctx context.Context) error
}

// Options configure New. Zero durations take the defaults.
type Options struct {
	// Log is for diagnostics (op, request id, codes); nil discards.
	Log *slog.Logger
	// Suspended, if set, reports whether the vault suspended this agent
	// (internal/leash, from leash.grant.updated): then nothing is sent,
	// and a `forbidden` answer is reported as the suspension.
	Suspended func() bool
	// OnForbidden, if set, is called (without locks held) for each
	// `forbidden` answer, so that internal/leash lists the grants again:
	// the numbered list tells it of a suspension or revocation. The
	// answer names no grant, so nothing is marked (AGENT-PLAN §4.5).
	OnForbidden func()
	// OnUnanswered, if set, is called (without locks held) when the
	// vault has been silent since sent (internal/access Unanswered: it
	// may be locked): a tool call that began at sent answers
	// vault_unreachable (silentLocked), or a request's last copy, sent
	// at sent, ran out with nothing from the vault since.
	OnUnanswered func(sent time.Time)
	// RunsApart: a run's leash.check_status answers are given apart, by
	// the run itself (the service's mcp.Runs, which knows who asked), so
	// Status says nothing of a run: it answers ErrExpired, as for an id it
	// does not know (chosen; not in the spec).
	RunsApart bool

	Wait       time.Duration // a tool call's wait, and the answer deadline (§4.4), before it returns pending or vault_unreachable
	Attempt    time.Duration // the wait for an answer before a retransmission
	Grace      time.Duration // the wait past a held request's exp
	Keep       time.Duration // how long an uncollected result or error is kept
	RetryPause time.Duration // the pause after a send that failed
	MaxPending int           // requests in flight and results kept, at once
}

// Label is a field's metadata in the catalog.
type Label struct {
	FieldID string `json:"field_id"`
	Label   string `json:"label"`
	Kind    string `json:"kind"`
}

// CatalogItem is an item the agent's grants include: metadata only.
// Ways, Programs and Hosts (VAULT-MESSAGING §10.11, 0.42.0 and 0.85.3;
// AGENT-PLAN §4.9) are what the member allows this agent for the item:
// its ways to use a secret, the programs it may run with it (the pinned
// path, never the hash) and the hosts of its proxy. A vault without them
// sends none, and none is passed on.
type CatalogItem struct {
	ItemID   string           `json:"item_id"`
	Name     string           `json:"name"`
	Category string           `json:"category"`
	Labels   []Label          `json:"labels"`
	Ways     []string         `json:"ways,omitzero"`
	Programs []CatalogProgram `json:"programs,omitempty"`
	Folders  []CatalogFolder  `json:"folders,omitzero"`
	Hosts    []string         `json:"hosts,omitempty"`
	// FoldersRefused: the vault's folders broke its own rules, or could
	// not be read, so none is used and Folders is empty (checkFolders).
	FoldersRefused bool `json:"-"`
}

// UnmarshalJSON reads an item as encoding/json would, but its folders
// on their own: a list that can't be read (a member of the wrong type)
// refuses that item's folders (FoldersRefused), not the whole catalog.
// An absent or null list stays none.
func (it *CatalogItem) UnmarshalJSON(b []byte) error {
	type plain CatalogItem
	var aux struct {
		plain
		Folders json.RawMessage `json:"folders"`
	}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	*it = CatalogItem(aux.plain)
	it.Folders, it.FoldersRefused = nil, false
	if len(aux.Folders) == 0 || string(aux.Folders) == "null" {
		return nil
	}
	if it.Folders = readFolders(aux.Folders); it.Folders == nil {
		it.Folders, it.FoldersRefused = []CatalogFolder{}, true
	}
	return nil
}

// readFolders reads a folders list as the vault does (itemspec
// parseFolders, with its strictjson): a list of objects, each with
// exactly the member `path`, a string, and an optional `write`, a
// boolean, false when absent (null is refused). nil if it can't be read;
// the vault's path and nesting rules are checkFolders'.
func readFolders(raw json.RawMessage) []CatalogFolder {
	arr, err := strictjson.AsArray(raw)
	if err != nil {
		return nil
	}
	fs := make([]CatalogFolder, 0, len(arr))
	for _, r := range arr {
		o, err := strictjson.AsObject(r)
		if err != nil {
			return nil
		}
		var f CatalogFolder
		if f.Path, err = o.String("path"); err != nil {
			return nil
		}
		if o.Has("write") {
			if f.Write, err = o.Bool("write"); err != nil {
				return nil
			}
		}
		fs = append(fs, f)
	}
	return fs
}

// CatalogFolder is one of an item's folders (VAULT-MESSAGING 0.93.0
// §10.11 "Member folders for runs"): a folder a run of the item may use
// as its cwd, and Write, whether the member allows changes there.
type CatalogFolder struct {
	Path  string `json:"path"`
	Write bool   `json:"write"`
}

// MaxFolders is the most folders an item has (§10.11).
const MaxFolders = 16

// CatalogProgram is a program an item may be run with: its name or
// path as the member allowed it, the pinned path when there is a pin,
// and the environment variable names the run may set.
type CatalogProgram struct {
	Program string   `json:"program"`
	Path    string   `json:"path,omitempty"`
	Env     []string `json:"env"`
}

// Field is an item field with its value. Value is the value's JSON text
// as the vault sent it (a string, or an address object); every field of
// a result has one (VAULT-MESSAGING §10.11: a field without `value`
// marks the vault's cached copy, which is never a result).
type Field struct {
	FieldID string          `json:"field_id"`
	Label   string          `json:"label"`
	Kind    string          `json:"kind"`
	Value   json.RawMessage `json:"value,omitempty"`
}

// Item is item.get's answer. Notes is the notes' JSON text (a string),
// absent when the vault sent none.
type Item struct {
	ItemID   string          `json:"item_id"`
	Name     string          `json:"name"`
	Category string          `json:"category"`
	Fields   []Field         `json:"fields"`
	Notes    json.RawMessage `json:"notes,omitempty"`
}

// Use is item.use's answer: HMAC-SHA-256 keyed with the field's value.
type Use struct {
	ItemID  string
	FieldID string
	Action  string
	Result  []byte // 32 bytes
}

// Result is an answered request. Exactly one of Catalog (for catalog,
// possibly empty), Item, Use and Run is set, by Op.
type Result struct {
	Op      string
	Catalog []CatalogItem
	Item    *Item
	Use     *Use
	Run     *RunValue
	Proxy   *ProxyValue
}

// Wipe zeroes the item's values and notes and the HMAC. The caller that
// receives a Result owns it and calls Wipe once it has used it.
func (r *Result) Wipe() {
	if r == nil {
		return
	}
	if r.Item != nil {
		for i := range r.Item.Fields {
			clear(r.Item.Fields[i].Value)
		}
		clear(r.Item.Notes)
	}
	if r.Use != nil {
		clear(r.Use.Result)
	}
	if r.Run != nil {
		// The whole buffer, not only the value: it was allocated for the
		// most the value could take (decodeValue).
		clear(r.Run.Value[:cap(r.Run.Value)])
	}
	if r.Proxy != nil {
		// The whole buffers, as for a run's value (decodeValue,
		// decodeShort).
		clear(r.Proxy.Value[:cap(r.Proxy.Value)])
		clear(r.Proxy.Header[:cap(r.Proxy.Header)])
		clear(r.Proxy.Prefix[:cap(r.Proxy.Prefix)])
	}
}

// Outcome is what a request or Status returns when it is not an error:
// a Result, or pending with the request's id.
type Outcome struct {
	Result *Result
	// Pending: no answer yet; check again with Status(RequestID).
	// RequestID is also set with a run's Result (Client.Run).
	Pending   bool
	RequestID string
	// Waiting: the vault holds the request for the member's approval.
	Waiting bool
	Text    string
	// Deadline, with a Result, is when the call's budget (AG9) ends:
	// what the caller still does with the result before answering (a
	// proxy's checks before opening) ends by then.
	Deadline time.Time
}

// Client makes agent.request requests. It is safe for concurrent use.
type Client struct {
	conn Conn
	acc  Access
	o    Options
	log  *slog.Logger
	life context.Context
	stop context.CancelFunc
	wg   sync.WaitGroup

	mu      sync.Mutex
	entries map[string]*entry
	closed  bool
}

// entry is one request; the fields after mu's comment are guarded by
// Client.mu.
type entry struct {
	id       string
	op       string
	itemID   string
	fieldID  string
	host     string // item.proxy's
	seconds  int    // item.proxy's asked lifetime; 0 for the default
	fields   []string
	body     json.RawMessage
	sentWith pairing.Access
	poke     chan struct{} // buffered 1: the deadline may have changed
	finished chan struct{} // closed when done
	// ctx is the request's lifetime (set by do before the request runs):
	// it ends at Close, when the tool call ends without the id
	// (abandoned), and once e is done. Every copy is sent under it, so a
	// copy is never deposited after the tool call is abandoned: the
	// connection withdraws one it has not sent yet, and stops one the relay
	// refused and would try again (only a POST already on the wire is out
	// of reach).
	ctx    context.Context
	cancel context.CancelFunc

	// Client.mu (set by do before the request runs; then written only by
	// its goroutine, in askAgain):
	wire    string    // the inner id in flight: id, or a new one after askAgain
	created time.Time // when the request in flight was made
	// createdAwake is awake.Now at created (createdAwakeOK if it could be
	// read): the clock that counts sleep.
	createdAwake   time.Duration
	createdAwakeOK bool
	// since: when the tool call began, access check included (set once,
	// before the request runs); silence is judged from it.
	since time.Time

	// answered: the vault answered an earlier request of e (one asked
	// again after it withheld the value), so it may have carried it out.
	// The run goroutine only.
	answered bool

	// Client.mu:
	waiting    bool
	approvalID string
	exp        time.Time
	done       bool
	doneAt     time.Time // when done was set: when the outcome arrived
	res        *Result
	err        *Error
	handed     bool // the tool call returned pending: kept for Status
	// late takes a run's outcome that comes once handed (RunRequest.Late).
	late      func(string, *Result, *Error)
	abandoned bool // the tool call ended without the id: dropped when done
	evict     *time.Timer
	// withdraw: a check's request (CatalogCheck), never handed on: one
	// not answered within the budget is withdrawn as an abandoned one is,
	// and the call answers ErrNotInTime.
	withdraw bool
	// arrived (Client.mu): when the vault's answer to the current inner
	// id was received, before it is read and logged (zero: none yet).
	// doneAt is this time for an outcome that came with an answer.
	arrived time.Time
	// reasked (Client.mu) is closed, and replaced, when the request is
	// asked again: an answer in hand was a copy without the value, so a
	// call waiting for it stops waiting.
	reasked chan struct{}
}

// New returns a Client over the vault connection and the access
// manager. Close stops it.
func New(conn Conn, acc Access, o Options) *Client {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.Wait, DefaultWait)
	def(&o.Attempt, DefaultAttempt)
	def(&o.Grace, DefaultGrace)
	def(&o.Keep, DefaultKeep)
	def(&o.RetryPause, DefaultRetryPause)
	if o.MaxPending <= 0 {
		o.MaxPending = DefaultMaxPending
	}
	c := &Client{conn: conn, acc: acc, o: o, log: o.Log, entries: map[string]*entry{}}
	if c.log == nil {
		c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	c.life, c.stop = context.WithCancel(context.Background())
	return c
}

// Close stops the requests' goroutines, waits for them, and zeroes and
// drops every kept result.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.stop()
	c.wg.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, e := range c.entries {
		c.dropLocked(id, e)
	}
}

var fieldIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// wayRE is the form of a way's name (use, run, proxy, reveal, §10.11).
var wayRE = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)

// maxWays bounds the ways passed on for one item (chosen; not in the
// spec): there are four today.
const maxWays = 8

// cleanWays keeps the ways that are short lower-case names, each once,
// in order, at most maxWays; never nil.
func cleanWays(in []string) []string {
	ways := []string{}
	for _, w := range in {
		if len(ways) == maxWays {
			break
		}
		if wayRE.MatchString(w) && !slices.Contains(ways, w) {
			ways = append(ways, w)
		}
	}
	return ways
}

func badInput(what string) *Error {
	return &Error{Code: "bad_request", Text: "The request is not valid: " + what + "."}
}

// ErrNotInTime: a check's request (CatalogCheck) had no answer within
// the budget and was withdrawn. Never an answer to a caller as it is:
// the caller says what could not be checked. Not an *Error: only this
// client makes it, so no error the vault sends (matched by code) is
// ever taken for it.
var ErrNotInTime = errors.New("request: a check had no answer within the budget")

// CatalogCheck is Catalog for a check the connector makes on its own
// (AGENT-PLAN §4.9, step 2): an answer within the budget is returned as
// Catalog's is; without one the request is withdrawn (Status never
// knows its id, and a late answer is dropped) and the call returns
// ErrNotInTime, never pending nor ErrUnreachable with an id.
func (c *Client) CatalogCheck(ctx context.Context) (*Outcome, error) {
	return c.do(ctx, &entry{op: OpCatalog, body: json.RawMessage(`{"op":"catalog"}`), withdraw: true})
}

// WithCallStart gives ctx the time its tool call began: every request
// made under it shares one budget (Options.Wait) from then on, so that
// a check made before a run's request counts in the run's 20 s (AG9;
// AGENT-PLAN §4.9, step 2). A start later than the request's own is
// ignored.
func WithCallStart(ctx context.Context, t time.Time) context.Context {
	return context.WithValue(ctx, callStartKey{}, t)
}

type callStartKey struct{}

// Catalog lists the items the agent's grants include
// (agent.request{op: "catalog"}; leash.list_available).
func (c *Client) Catalog(ctx context.Context) (*Outcome, error) {
	return c.do(ctx, &entry{op: OpCatalog, body: json.RawMessage(`{"op":"catalog"}`)})
}

// Get reads an item, or only the given fields (agent.request{op:
// "item.get"}; leash.request_secret).
func (c *Client) Get(ctx context.Context, itemID string, fields []string) (*Outcome, error) {
	if !envelope.ValidULID(itemID) {
		return nil, badInput("item_id is not an item id")
	}
	if fields != nil && (len(fields) == 0 || len(fields) > MaxFields) {
		return nil, badInput(fmt.Sprintf("fields must name 1 to %d fields", MaxFields))
	}
	seen := map[string]bool{}
	for _, f := range fields {
		if !fieldIDRE.MatchString(f) || seen[f] {
			return nil, badInput("fields must be distinct field ids")
		}
		seen[f] = true
	}
	m := map[string]any{"op": OpGet, "item_id": itemID}
	if fields != nil {
		m["fields"] = fields
	}
	body, _ := json.Marshal(m)
	return c.do(ctx, &entry{op: OpGet, itemID: itemID, fields: append([]string(nil), fields...), body: body})
}

// Use computes HMAC-SHA-256 keyed with a field's value over data,
// without the value leaving the vault (agent.request{op: "item.use"};
// leash.execute_action).
func (c *Client) Use(ctx context.Context, itemID, fieldID string, data []byte) (*Outcome, error) {
	if !envelope.ValidULID(itemID) {
		return nil, badInput("item_id is not an item id")
	}
	if !fieldIDRE.MatchString(fieldID) {
		return nil, badInput("field_id is not a field id")
	}
	if len(data) == 0 || len(data) > MaxUseData {
		return nil, badInput(fmt.Sprintf("data must be 1 to %d bytes", MaxUseData))
	}
	body, _ := json.Marshal(map[string]any{"op": OpUse, "item_id": itemID, "field_id": fieldID,
		"action": "hmac-sha256", "data": base64.StdEncoding.EncodeToString(data)})
	return c.do(ctx, &entry{op: OpUse, itemID: itemID, fieldID: fieldID, body: body})
}

// Closed reports whether Close was called (Close zeroes every result
// kept).
func (c *Client) Closed() bool { return c.isClosed() }

// RunsApart reports whether the client was made with RunsApart.
func (c *Client) RunsApart() bool { return c.o.RunsApart }

// isClosed reports whether Close was called.
func (c *Client) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// do sends e's request and waits for its outcome up to Options.Wait in
// all (AG9's budget), access check included: internal/access may wait
// for the vault (a probe, a device.session.request), and is stopped at
// the budget's end with ErrUnreachable while its request goes on. A
// call whose ctx has ended, or after Close, sends nothing and asks the
// phone for nothing.
func (c *Client) do(ctx context.Context, e *entry) (*Outcome, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.isClosed() {
		return nil, ErrStopped
	}
	if c.o.Suspended != nil && c.o.Suspended() {
		return nil, ErrSuspended
	}
	since := time.Now()
	if t, ok := ctx.Value(callStartKey{}).(time.Time); ok && t.Before(since) {
		since = t
	}
	budgetEnd := since.Add(c.o.Wait)
	bctx, cancel := context.WithDeadline(ctx, budgetEnd)
	err := c.acc.Ensure(bctx)
	cancel()
	if cerr := ctx.Err(); cerr != nil {
		return nil, cerr
	}
	if err != nil {
		return nil, fromAccess(err)
	}
	id, err := c.conn.NewID()
	if err != nil {
		return nil, ErrStopped
	}
	e.id, e.wire, e.created, e.since = id, id, time.Now(), since
	e.createdAwake, e.createdAwakeOK = awakeNow()
	e.sentWith = c.acc.Snapshot()
	e.poke, e.finished, e.reasked = make(chan struct{}, 1), make(chan struct{}), make(chan struct{})
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrStopped
	}
	if ctx.Err() != nil {
		c.mu.Unlock()
		return nil, ctx.Err()
	}
	if c.heldLocked() >= c.o.MaxPending {
		c.mu.Unlock()
		return nil, ErrTooMany
	}
	e.ctx, e.cancel = context.WithCancel(c.life)
	c.entries[id] = e
	c.wg.Add(1)
	c.mu.Unlock()
	c.log.Info("agent.request", "op", e.op, "id", id)
	go c.run(e)

	t := time.NewTimer(max(time.Until(budgetEnd), 0))
	defer t.Stop()
	select {
	case <-e.finished:
	case <-t.C:
	case <-ctx.Done():
	}
	if beforeCollect != nil {
		beforeCollect(c)
	}
	c.mu.Lock()
	if !e.done && e.withdraw && !e.arrived.IsZero() && !e.arrived.After(budgetEnd) {
		// A check's answer that came within the budget is in hand, still
		// being read: the call waits for it rather than take it for none,
		// unless it turns out to be a copy without the value, which is
		// asked again: then the budget is over.
		reasked := e.reasked
		c.mu.Unlock()
		select {
		case <-e.finished:
		case <-reasked:
		case <-ctx.Done():
		}
		c.mu.Lock()
	}
	if e.done && e.withdraw && e.doneAt.After(budgetEnd) {
		// A check's answer is judged by when it arrived, not by when
		// this call got the lock: one that came after the budget is not
		// in time, and is dropped.
		c.dropLocked(e.id, e)
		c.mu.Unlock()
		c.log.Info("agent.request withdrawn: its answer came after the budget", "op", e.op, "id", e.id)
		return nil, ErrNotInTime
	}
	if e.done {
		res, rerr := c.takeLocked(e)
		c.mu.Unlock()
		if res == nil && rerr == nil {
			// Close dropped (and zeroed) the result between its arrival
			// and this collection: the call has nothing to give, and
			// never answers success without it.
			return nil, ErrStopped
		}
		res, rerr = expireAtCollect(res, rerr, c.conn.ClockSuspect)
		return c.report(ctx, res, rerr, budgetEnd)
	}
	if ctx.Err() != nil {
		// The tool call ended before it got the id: nobody can collect
		// the result, so it is dropped when it arrives, and no copy of
		// the request is deposited from now on: one the connection has
		// not yet sent is withdrawn, and none is sent again.
		e.abandoned = true
		e.cancel()
		c.mu.Unlock()
		return nil, ctx.Err()
	}
	if e.withdraw {
		// A check is never handed on: withdrawn as an abandoned call's
		// request is, so no one can ask for it by its id. A silent
		// vault still makes the access session suspect.
		silent := c.silentLocked(e)
		e.abandoned = true
		e.cancel()
		c.mu.Unlock()
		if silent && c.o.OnUnanswered != nil {
			c.o.OnUnanswered(since)
		}
		c.log.Info("agent.request withdrawn: no answer within the budget", "op", e.op, "id", e.id)
		return nil, ErrNotInTime
	}
	e.handed = true
	if c.silentLocked(e) {
		// The vault has sent nothing at all since the tool call began: it
		// may be locked (AGENT-PLAN §4.4). The request stays in flight,
		// and Status still collects a late answer. The access session is
		// suspect from now on.
		c.mu.Unlock()
		if c.o.OnUnanswered != nil {
			c.o.OnUnanswered(since)
		}
		return nil, c.unreachableIn(e)
	}
	out := pendingLocked(e)
	c.mu.Unlock()
	return out, nil
}

// silentLocked reports whether e has had no sign from the vault: no
// answer, no approval.waiting, and nothing else received from the vault
// either since its tool call began (c.mu held): the access check's
// answers, and an answer that made it ask again, count. Then e is only
// slow, and stays pending. (What is received is judged when it arrives,
// so messages the vault sent before it locked and that arrive late count
// too.)
func (c *Client) silentLocked(e *entry) bool {
	return !e.done && !e.waiting && c.silentSince(e.since)
}

// silentSince reports whether nothing at all has been received from the
// vault since t. Contact at t itself counts as contact, so a tie on a
// coarse clock is never taken for silence.
func (c *Client) silentSince(t time.Time) bool {
	return c.conn.LastContact().Before(t)
}

// unreachableIn is vault_unreachable for e, still in flight. While the
// relay refuses this computer's timestamps it carries the clock text; the
// code stays vault_unreachable with the request id, which tells the agent
// the request is still in flight (chosen; the owner's clock text, Ground
// Control 22094, on the in-flight answer).
func (c *Client) unreachableIn(e *entry) *Error {
	text := ErrUnreachable.Text
	if c.conn.ClockSuspect() {
		text = ErrClockWrong.Text
	}
	return &Error{Code: ErrUnreachable.Code, Text: text, RequestID: e.id, local: true}
}

// Pending is Status for a run's or a proxy's request still in flight,
// whose outcome the run or the proxy keeps (RunsApart): pending
// (Waiting while the vault holds it for approval) or, while the vault
// has given no sign since the tool call began, ErrUnreachable with its
// id. A request that is done, or not known, gives ErrExpired: its
// outcome is the run's or the proxy's to give.
func (c *Client) Pending(requestID string) (*Outcome, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[requestID]
	if e == nil || !e.handed || e.done {
		return nil, ErrExpired
	}
	if c.silentLocked(e) {
		return nil, c.unreachableIn(e)
	}
	return pendingLocked(e), nil
}

// Status returns a pending request's outcome (leash.check_status): still
// pending (Waiting when the vault holds it for approval), its result
// (once), or its error. While the vault has given no sign since the
// tool call began (silentLocked) it answers ErrUnreachable with RequestID set
// (the request stays in flight, AGENT-PLAN §4.4). Once a held request's
// approval window (its exp) has passed it is still pending, but no
// longer Waiting, with TextApprovalPassed: the vault may still run it
// and answer under the same id. An id that is not known, whose
// result was already returned or dropped, gives ErrExpired; so does a
// run's or a proxy's with RunsApart.
func (c *Client) Status(ctx context.Context, requestID string) (*Outcome, error) {
	c.mu.Lock()
	e := c.entries[requestID]
	if e == nil || !e.handed || (c.o.RunsApart && handsOn(e.op)) {
		c.mu.Unlock()
		return nil, ErrExpired
	}
	if !e.done {
		// Only a request whose call answered at the deadline is here, so
		// silence alone decides.
		if c.silentLocked(e) {
			c.mu.Unlock()
			return nil, c.unreachableIn(e)
		}
		out := pendingLocked(e)
		c.mu.Unlock()
		return out, nil
	}
	if e.res != nil {
		res, _ := c.takeLocked(e)
		c.mu.Unlock()
		// A backstop: a proxy's result is never kept for Status (its
		// late value goes to Late or is zeroed on arrival), but one that
		// were would be checked as its call's is.
		res, rerr := expireAtCollect(res, nil, c.conn.ClockSuspect)
		return c.report(ctx, res, rerr, time.Now().Add(c.o.Wait))
	}
	rerr := e.err // errors are kept until evicted: they hold no secret
	c.mu.Unlock()
	return c.report(ctx, nil, rerr, time.Now().Add(c.o.Wait))
}

// handOff is the call that gives Late a late outcome, after the lock.
// A proxy whose time has run out by then is zeroed and handed on as
// ErrProxyExpired (expireAtCollect, with suspect). Late owns r once it
// returns; if it panics instead, r is zeroed as the panic unwinds:
// nothing else holds it.
func handOff(late func(string, *Result, *Error), id string, r *Result, er *Error, suspect func() bool) func() {
	return func() {
		r, er = expireAtCollect(r, er, suspect)
		owned := false
		defer func() {
			if !owned {
				r.Wipe()
			}
		}()
		late(id, r, er)
		owned = true
	}
}

// expireAtCollect checks a result again as it is handed over (to its
// call, or to Late): a proxy whose expires_at has passed since its
// answer arrived is zeroed, and ErrProxyExpired given instead; with the
// clock's text when suspect (if not nil) says this computer's clock is
// suspect, the likelier cause then, as for an answer already past on
// arrival.
func expireAtCollect(res *Result, err *Error, suspect func() bool) (*Result, *Error) {
	if res != nil && res.Proxy != nil && !res.Proxy.ExpiresAt.After(proxyNow()) {
		res.Wipe()
		if suspect != nil && suspect() {
			return nil, errProxyExpiredClock
		}
		return nil, ErrProxyExpired
	}
	return res, err
}

// beforeCollect, when set, runs in do between the request's end (or its
// call's deadline) and the collection of its outcome: a test sees the
// window through it.
var beforeCollect func(*Client)

// heldLocked counts the requests in flight and the results kept (kept
// errors are small and do not count).
func (c *Client) heldLocked() int {
	n := 0
	for _, e := range c.entries {
		if !e.done || e.res != nil {
			n++
		}
	}
	return n
}

func pendingLocked(e *entry) *Outcome {
	o := &Outcome{Pending: true, RequestID: e.id, Waiting: e.waiting, Text: TextInFlight}
	switch {
	case e.waiting && !time.Now().Before(e.exp):
		// The approval's window has passed: the member can no longer
		// answer it, so it no longer waits for the member; the vault's
		// answer (normally approval_timeout, or an approval given just
		// in time) is still collected under the same id.
		o.Waiting, o.Text = false, TextApprovalPassed
	case e.waiting:
		o.Text = TextWaiting
	}
	switch e.op {
	case OpRun:
		o.Text = TextRunPending
	case OpProxy:
		o.Text = TextProxyPending
	}
	return o
}

// takeLocked removes a done entry and returns its outcome.
func (c *Client) takeLocked(e *entry) (*Result, *Error) {
	if e.evict != nil {
		e.evict.Stop()
	}
	delete(c.entries, e.id)
	res, err := e.res, e.err
	e.res = nil
	return res, err
}

// dropLocked removes an entry and zeroes its result.
func (c *Client) dropLocked(id string, e *entry) {
	if e.evict != nil {
		e.evict.Stop()
	}
	e.res.Wipe()
	e.res = nil
	delete(c.entries, id)
}

// report turns a final outcome into the tool's answer. A
// session_required answer asks for access now, in this tool call (AG8),
// until the call's budget ends at deadline: the access manager's answer
// is returned, or ErrSession if a session exists again.
func (c *Client) report(ctx context.Context, res *Result, err *Error, deadline time.Time) (*Outcome, error) {
	if err != nil {
		if err.Code == ErrSession.Code && ctx.Err() == nil && !c.isClosed() {
			bctx, cancel := context.WithDeadline(ctx, deadline)
			aerr := c.acc.Ensure(bctx)
			cancel()
			if aerr != nil {
				return nil, fromAccess(aerr)
			}
		}
		return nil, err
	}
	return &Outcome{Result: res, Deadline: deadline}, nil
}

// fromAccess converts internal/access's errors.
func fromAccess(err error) *Error {
	var ae *access.Error
	switch {
	case errors.As(err, &ae):
		return &Error{Code: ae.Code, Text: ae.Text, Until: ae.Until, local: true}
	case errors.Is(err, vaultconn.ErrRefused):
		return ErrRefused
	default:
		return &Error{Code: "access_error", Text: err.Error()}
	}
}

// OnEvent takes the vault's events (vaultconn.Options.OnEvent; it must
// not block): approval.waiting{approval_id, request_id, exp} (§6.8)
// makes the request's goroutine wait until exp plus Options.Grace. It
// tolerates duplicates and reordering (§8.4): a repeated or older
// approval.waiting never shortens the wait, and one that arrives after
// the answer, or for a request not known, changes nothing.
func (c *Client) OnEvent(ev vaultconn.Event) {
	if ev.Type != "approval.waiting" {
		return
	}
	var b struct {
		ApprovalID string `json:"approval_id"`
		RequestID  string `json:"request_id"`
		Exp        string `json:"exp"`
	}
	if json.Unmarshal(ev.Body, &b) != nil || b.RequestID == "" {
		c.log.Warn("malformed event", "type", ev.Type, "id", ev.ID)
		return
	}
	now := time.Now()
	limit := now.Add(ApprovalTTL + time.Minute)
	exp, err := time.Parse(time.RFC3339Nano, b.Exp)
	if err != nil || exp.After(limit) {
		exp = now.Add(ApprovalTTL)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.byWireLocked(b.RequestID)
	if e == nil || e.done {
		return
	}
	if !e.waiting || exp.After(e.exp) {
		e.waiting, e.exp, e.approvalID = true, exp, b.ApprovalID
		c.log.Info("held for approval", "op", e.op, "id", e.id, "approval_id", b.ApprovalID)
	}
	select {
	case e.poke <- struct{}{}:
	default:
	}
}

// byWireLocked finds the request whose inner id in flight is id; an
// event about an inner id that a request replaced with a new one is
// stale.
func (c *Client) byWireLocked(id string) *entry {
	if e := c.entries[id]; e != nil && e.wire == id {
		return e
	}
	for _, e := range c.entries {
		if e.wire == id {
			return e
		}
	}
	return nil
}

var errAttemptTimeout = errors.New("no answer in time")

// run sends e's request and records the answer; an answer that withheld
// the value makes it ask again (AskAgain).
func (c *Client) run(e *entry) {
	defer c.wg.Done()
	for asked := 0; ; asked++ {
		resp := c.send(e)
		if resp != nil {
			e.answered = true
			c.mu.Lock()
			e.arrived = time.Now()
			c.mu.Unlock()
		}
		if resp == nil || !c.answer(e, resp, asked < AskAgain) || !c.askAgain(e) {
			return
		}
	}
}

// askAgain makes e a new request under a new inner id, after an answer
// that withheld the value (VAULT-MESSAGING §8.2). It keeps e.id for
// Status, and forgets the old request's approval: the vault decides the
// new one again, and a held one gets its own approval.waiting. Like the
// first request, it renews no access session (AGENT-PLAN §4.4): without
// one the vault answers session_required.
// Nothing is sent for a request whose tool call ended without its id
// (nobody could collect the value, and the new request would count a use
// and may ask the member), for a suspended agent, or while the vault is
// known to be held (§4.4: it would answer owner_check_required). It
// returns false when it ended e instead.
func (c *Client) askAgain(e *entry) bool {
	c.mu.Lock()
	abandoned := e.abandoned
	// The answer in hand is now known to be a copy without the value: a
	// call waiting for it stops now, before the session check below, which
	// may take a while (its budget is over). The answer is forgotten in
	// the same step, so that a call whose budget ends during that check
	// doesn't wait on the new channel for the next answer.
	if e.reasked != nil {
		close(e.reasked)
	}
	e.reasked = make(chan struct{})
	e.arrived = time.Time{}
	c.mu.Unlock()
	switch {
	case abandoned:
		c.log.Info("agent.request not asked again: nobody waits for it", "op", e.op, "id", e.id)
		c.finish(e, nil, ErrWithheld)
		return false
	case c.o.Suspended != nil && c.o.Suspended():
		c.finish(e, nil, ErrSuspended)
		return false
	case c.acc.Held():
		c.finish(e, nil, ErrOwnerCheck)
		return false
	}
	// After a resume or a clock jump the session is checked with the vault
	// first; a request asked again without one is answered
	// session_required.
	if err := c.acc.Verify(c.life); err != nil {
		if c.life.Err() != nil {
			c.finish(e, nil, ErrStopped)
		} else {
			c.finish(e, nil, fromAccess(err))
		}
		return false
	}
	id, err := c.conn.NewID()
	if err != nil {
		c.finish(e, nil, ErrStopped)
		return false
	}
	c.mu.Lock()
	if c.closed || c.life.Err() != nil || e.abandoned {
		c.mu.Unlock()
		c.finish(e, nil, ErrStopped)
		return false
	}
	e.wire, e.created, e.arrived = id, time.Now(), time.Time{}
	e.createdAwake, e.createdAwakeOK = awakeNow()
	e.waiting, e.exp, e.approvalID = false, time.Time{}, ""
	c.mu.Unlock()
	e.sentWith = c.acc.Snapshot()
	c.log.Info("agent.request asked again", "op", e.op, "id", e.id, "inner_id", id)
	return true
}

// send sends e's request under its inner id, and again under the same
// inner id while no answer comes (at most Retransmissions times). It
// returns the answer, or nil once it has ended e without one.
func (c *Client) send(e *entry) *vaultconn.Response {
	var last time.Time      // when the last copy was sent
	var deposited time.Time // when the last copy the vault was given was sent (zero: none)
	// maybeGiven: a copy's deposit may have been taken, its outcome unseen
	// (vaultconn.VaultMayHave), or the vault answered an earlier request
	// of e (asked again): either way it may have carried it out.
	maybeGiven := e.answered
	for n := 0; n <= Retransmissions; n++ {
		if n > 0 {
			// A tool call that ended without the id: nobody can collect
			// the answer, so nothing more is sent (the vault would run
			// it, and may ask the member).
			if c.isAbandoned(e) {
				c.log.Info("agent.request not sent again: nobody waits for it", "op", e.op, "id", e.id)
				c.finish(e, nil, c.unreachableEnd())
				return nil
			}
			c.log.Info("agent.request sent again", "op", e.op, "id", e.id, "inner_id", e.wire, "attempt", n+1)
		}
		last = time.Now()
		resp, err := c.attempt(e)
		if err == nil && resp != nil {
			return resp
		}
		switch {
		case c.life.Err() != nil:
			c.finish(e, nil, ErrStopped)
			return nil
		case c.isAbandoned(e):
			// The copy was withdrawn, or its wait cut short, when the
			// tool call ended without the id; no other copy follows.
			// The vault's silence is not judged (OnUnanswered): the
			// request did not wait out its copies, so a short tool call
			// would make every session suspect.
			c.log.Info("agent.request ended: nobody waits for it", "op", e.op, "id", e.id)
			c.finish(e, nil, c.unreachableEnd())
			return nil
		case errors.Is(err, vaultconn.ErrRefused):
			// A copy the vault may have: say so, so that the request
			// isn't simply made again.
			if vaultconn.VaultMayHave(err) || !deposited.IsZero() || maybeGiven {
				c.finish(e, nil, ErrRefusedMaybeDone)
			} else {
				c.finish(e, nil, ErrRefused)
			}
			return nil
		case errors.Is(err, vaultconn.ErrStopped):
			c.finish(e, nil, ErrStopped)
			return nil
		case errors.Is(err, vaultconn.ErrSuperseded):
			// Another send under this inner id now waits for the answer,
			// so this copy will never get it; and it was sent, so sending
			// it again would only supersede that one in turn. This
			// package never has two copies of one request in flight, so
			// this is not expected; the request ends.
			c.log.Warn("agent.request superseded", "op", e.op, "id", e.id)
			c.finish(e, nil, ErrSuperseded)
			return nil
		case errors.Is(err, vaultconn.ErrRoundOpen):
			// Not sent: the relay refused this agent's token and the
			// connection reads for a newer one (VAULT-MESSAGING §8.6).
			// Another copy now would meet the same round, and a later one
			// could go out after the agent was told: the request ends now,
			// with no id to check. If an earlier copy may have been taken,
			// the agent is told that it may have been carried out.
			if vaultconn.VaultMayHave(err) || !deposited.IsZero() || maybeGiven {
				c.finish(e, nil, ErrRefusedMaybeDone)
			} else {
				c.finish(e, nil, ErrRenewing)
			}
			return nil
		case errors.Is(err, errAttemptTimeout):
			// The attempt's time ran out: the vault was given this copy
			// only if the connection may have deposited it (not while it
			// waited in the queue).
			if vaultconn.VaultMayHave(err) {
				deposited = last
			}
			// A failed deposit the relay asked to wait for, held by the
			// connection for the vault's answer when the time ran out: no
			// copy goes before that wait ends (below).
			var rw *vaultconn.RelayWait
			if !errors.As(err, &rw) || rw.Wait <= 0 {
				// No wait, or one already over: the next copy goes now.
				break
			}
			fallthrough
		default:
			// The deposit failed (the relay was unreachable, or asked
			// this computer to wait): the vault has not seen this copy.
			// Pause, then send it again: the later of RetryPause and the
			// relay's wait, if that ends within this attempt's deadline;
			// otherwise the request ends now, unreachable.
			// The last copy not sent ends the request now: nothing would
			// follow the pause. The vault's silence since a copy it never
			// got says nothing about it; since the last copy it was given,
			// it does (OnUnanswered).
			if vaultconn.VaultMayHave(err) {
				maybeGiven = true
			}
			d := c.o.RetryPause
			var rw *vaultconn.RelayWait
			if errors.As(err, &rw) {
				d = max(d, rw.Wait)
			}
			if n == Retransmissions || time.Now().Add(d).After(c.deadline(e, last)) {
				c.log.Warn("agent.request not sent; no copy left within its deadline", "op", e.op, "id", e.id, "wait", d.Round(time.Second).String())
				c.unanswered(deposited)
				c.finish(e, nil, c.unreachableEnd())
				return nil
			}
			c.log.Warn("agent.request not sent", "op", e.op, "id", e.id, "wait", d.Round(time.Second).String())
			// The pause ends early when the tool call ends without the
			// id; the check at the next copy then ends the request.
			t := time.NewTimer(d)
			select {
			case <-t.C:
			case <-e.ctx.Done():
				t.Stop()
			}
			if c.life.Err() != nil {
				c.finish(e, nil, ErrStopped)
				return nil
			}
		}
	}
	c.log.Warn("agent.request unanswered", "op", e.op, "id", e.id)
	// Nothing at all from the vault since the last copy, over its whole
	// wait: the session is suspect, even if the vault was heard from
	// earlier in the request.
	c.unanswered(deposited)
	c.finish(e, nil, c.unreachableEnd())
	return nil
}

// isAbandoned reports whether e's tool call ended without its id.
func (c *Client) isAbandoned(e *entry) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return e.abandoned
}

// unanswered calls OnUnanswered when the vault has sent nothing at all
// since sent, the time the last copy it was given went (zero: none was
// given, and its silence says nothing).
func (c *Client) unanswered(sent time.Time) {
	if !sent.IsZero() && c.o.OnUnanswered != nil && c.silentSince(sent) {
		c.o.OnUnanswered(sent)
	}
}

// unreachableEnd is the final answer of a request the vault could not
// be reached for: clock_wrong while the relay refuses this computer's
// timestamps.
func (c *Client) unreachableEnd() *Error {
	if c.conn.ClockSuspect() {
		return ErrClockWrong
	}
	return ErrUnreachable
}

// deadline is when the current attempt, started at start, stops
// waiting: Options.Attempt after it, or a held request's exp plus
// Options.Grace if later.
func (c *Client) deadline(e *entry, start time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := start.Add(c.o.Attempt)
	if e.waiting {
		if a := e.exp.Add(c.o.Grace); a.After(d) {
			d = a
		}
	}
	return d
}

// attempt sends one copy of e's request and waits for its answer until
// the deadline, which approval.waiting may move while it waits.
func (c *Client) attempt(e *entry) (*vaultconn.Response, error) {
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	start := time.Now()
	timedOut := make(chan struct{})
	go func() {
		for {
			t := time.NewTimer(time.Until(c.deadline(e, start)))
			select {
			case <-t.C:
				if !time.Now().Before(c.deadline(e, start)) {
					close(timedOut)
					cancel()
					return
				}
			case <-e.poke:
				t.Stop()
			case <-ctx.Done():
				t.Stop()
				return
			}
		}
	}()
	// Each copy gets its own body, handed to the connection: after a
	// cancellation (a timeout, or Close) the connection may still be
	// encrypting it, so it is zeroed only once the connection has
	// answered for it, and e.body (which finish zeroes) is never shared.
	body := append(json.RawMessage(nil), e.body...)
	resp, err := c.conn.RequestWithID(ctx, e.wire, "agent.request", body)
	if handedBack(err) {
		clear(body)
	}
	if err != nil {
		select {
		case <-timedOut:
			// err says whether the connection may have deposited it
			// (vaultconn.VaultMayHave).
			return nil, fmt.Errorf("%w: %w", errAttemptTimeout, err)
		default:
		}
		return nil, err
	}
	return resp, nil
}

// handedBack reports whether RequestWithID's outcome err means the
// connection is done with the body: it answered, or failed the send.
// After a cancellation or a stop it may still hold the body, which is
// then left to the garbage collector.
func handedBack(err error) bool {
	return err == nil || !(errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, vaultconn.ErrStopped))
}

// answer records the vault's answer; the response body is zeroed once
// it is parsed. An answer that withheld the value ends e only when it
// may not ask again (ErrWithheld); otherwise answer returns true, and e
// is to be asked again.
func (c *Client) answer(e *entry, resp *vaultconn.Response, mayAskAgain bool) bool {
	// Zeroed as soon as it is parsed, before finish hands the outcome on:
	// once a caller has its answer, the body holds nothing. parse copies
	// what it keeps (a json.RawMessage field is a copy), so nothing of the
	// result shares the body's memory.
	defer clear(resp.Body) // a backstop, for a panic on the way
	// A response has its request's type (VAULT-MESSAGING §8.1): any other
	// is not this request's answer, whatever it says, and nothing of it is
	// read, for every op.
	if resp.Type != "agent.request" {
		clear(resp.Body)
		c.log.Warn("agent.request answered with another type", "op", e.op, "id", e.id)
		c.finish(e, nil, ErrProtocol)
		return false
	}
	if resp.OK {
		res, err := parse(e, resp.Body)
		clear(resp.Body)
		switch {
		case errors.Is(err, errWithheld) && mayAskAgain:
			c.log.Info("agent.request answered without the value", "op", e.op, "id", e.id, "inner_id", e.wire)
			return true
		case errors.Is(err, errWithheld):
			c.log.Warn("agent.request answered without the value again", "op", e.op, "id", e.id, "inner_id", e.wire)
			c.finish(e, nil, ErrWithheld)
			return false
		case errors.Is(err, errProxyTooFar):
			// A grant further ahead than asked is not this request's
			// answer; when this computer's clock is suspect, the clock
			// is the likelier cause, and the text says so.
			suspect := c.conn.ClockSuspect()
			c.log.Warn("agent.request: a proxy's expires_at is further ahead than asked", "op", e.op, "id", e.id, "clock_suspect", suspect)
			perr := ErrProtocol
			if suspect {
				perr = &Error{Code: ErrProtocol.Code, Text: ErrClockWrong.Text}
			}
			c.finish(e, nil, perr)
			return false
		case errors.Is(err, errProxyExpired):
			// An answer whose expires_at is at or before this computer's
			// time of day opens no proxy and is protocol_error (AGENT-PLAN
			// §4.9 "The end"), its clock text when the clock is suspect,
			// as for one too far ahead.
			suspect := c.conn.ClockSuspect()
			c.log.Warn("agent.request: a proxy's time had run out when its answer arrived", "op", e.op, "id", e.id, "clock_suspect", suspect)
			perr := ErrProtocol
			if suspect {
				perr = &Error{Code: ErrProtocol.Code, Text: ErrClockWrong.Text}
			}
			c.finish(e, nil, perr)
			return false
		case err != nil:
			c.log.Warn("agent.request answer not readable", "op", e.op, "id", e.id)
			c.finish(e, nil, ErrProtocol)
			return false
		}
		c.log.Info("agent.request answered", "op", e.op, "id", e.id)
		c.finish(e, res, nil)
		return false
	}
	code := resp.ErrorCode
	// way_not_allowed's body names the ways the item allows: parsed
	// before the body is zeroed (its strings are copies).
	var notAllowed *Error
	switch code {
	case "way_not_allowed":
		notAllowed = wayNotAllowed(resp.Body)
	case "env_not_allowed":
		notAllowed = envNotAllowed(resp.Body)
	case "cwd_not_allowed":
		notAllowed = cwdNotAllowed(resp.Body)
	}
	clear(resp.Body)
	c.log.Info("agent.request refused", "op", e.op, "id", e.id, "code", code)
	switch code {
	case "session_required", "owner_check_required":
		c.acc.OnAnswer(code, e.sentWith)
	}
	var err *Error
	switch code {
	case "forbidden":
		err = ErrForbidden
		if c.o.Suspended != nil && c.o.Suspended() {
			err = ErrSuspended
		}
		if c.o.OnForbidden != nil {
			c.o.OnForbidden()
		}
	case "denied":
		err = ErrDenied
	case "approval_timeout":
		err = ErrTimeout
	case "owner_check_required":
		err = ErrOwnerCheck
	case "session_required":
		err = ErrSession
	case "not_found":
		err = ErrNotFound
	case "limit":
		err = ErrLimit
	case "way_not_allowed", "env_not_allowed", "cwd_not_allowed":
		err = notAllowed
	case "program_not_allowed":
		err = ErrProgramNotAllowed
	case "bad_request":
		err = badInput("your vault refused it")
	default:
		sc := sanitize(code)
		err = &Error{Code: sc, Text: "Your vault refused the request (" + sc + ")."}
	}
	c.finish(e, nil, err)
	return false
}

// TextWayNotAllowed answers way_not_allowed (AGENT-PLAN §11); %s is the
// ways the item allows.
const TextWayNotAllowed = "Your vault does not allow this agent to use that item this way. It allows: %s. You can change this on your phone."

// wayNotAllowed is the error for a way_not_allowed answer, whose body
// {ways} names the ways the item allows (§10.11). A way that is not a
// short lower-case name, or a repeated one, is left out, and at most
// maxWays are kept; a body that does not parse gives no ways.
func wayNotAllowed(body json.RawMessage) *Error {
	var b struct {
		Ways []string `json:"ways"`
	}
	_ = json.Unmarshal(body, &b)
	ways := cleanWays(b.Ways)
	list := "none"
	if len(ways) > 0 {
		list = strings.Join(ways, ", ")
	}
	return &Error{Code: "way_not_allowed", Text: fmt.Sprintf(TextWayNotAllowed, list), Ways: ways}
}

// finish records e's final outcome.
func (c *Client) finish(e *entry, res *Result, err *Error) {
	var hand func()
	c.mu.Lock()
	defer func() {
		c.mu.Unlock()
		if hand != nil {
			hand()
		}
	}()
	clear(e.body)
	// A run's or a proxy's (handsOn): what the connector starts with its
	// value, once its tool call has returned.
	notStarted, late, handedOn := lateErrors(e.op)
	if e.handed && handsOn(e.op) && e.late != nil && res != nil && (c.closed || c.life.Err() != nil) {
		// The client is closing: its session has ended, so the run never
		// starts (the proxy never opens). The value is zeroed now, and
		// the run told ErrStopped.
		res.Wipe()
		res, err = nil, ErrStopped
		c.log.Warn("agent.request: a value came as its session ended and was not used", "op", e.op, "id", e.id)
	}
	if e.handed && handsOn(e.op) && e.late != nil {
		// The run that asked takes its outcome, value and all, after the
		// lock; Status keeps only ErrRunHandedOn (the run's own answers
		// are its to give). Likewise a proxy.
		hand = handOff(e.late, e.id, res, err, c.conn.ClockSuspect)
		r := res
		res, err = nil, handedOn
		c.log.Info("agent.request: a late outcome was handed to its run or proxy", "op", e.op, "id", e.id, "value", r != nil)
	}
	if e.handed && handsOn(e.op) && res != nil {
		// A value that arrives once its tool call returned (pending, or
		// vault_unreachable with the id) has no run or proxy to go to:
		// zeroed now, never kept for Status. The text says the phone
		// approved it only when the vault referred it (approval.waiting).
		res.Wipe()
		res, err = nil, late
		if e.waiting {
			err = notStarted
		}
		c.log.Warn("agent.request: a value that came after its tool call ended was not used", "op", e.op, "id", e.id, "referred", e.waiting)
	}
	at := e.arrived
	if at.IsZero() {
		at = time.Now()
	}
	e.done, e.doneAt, e.res, e.err = true, at, res, err
	e.cancel()
	if finishHook != nil {
		finishHook()
	}
	close(e.finished)
	switch {
	case e.abandoned || c.closed:
		c.dropLocked(e.id, e)
	case e.handed:
		c.scheduleLocked(e)
	}
	// Otherwise the tool call that made it is about to take it.
}

// scheduleLocked drops e Options.Keep after now.
func (c *Client) scheduleLocked(e *entry) {
	e.evict = time.AfterFunc(c.o.Keep, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.entries[e.id] == e {
			c.dropLocked(e.id, e)
		}
	})
}

// sanitize keeps a vault error code printable and short.
func sanitize(s string) string {
	b := make([]byte, 0, 64)
	for i := 0; i < len(s) && len(b) < 64; i++ {
		ch := s[i]
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.' {
			b = append(b, ch)
		}
	}
	if len(b) == 0 {
		return "error"
	}
	return string(b)
}

// finishHook, set only by tests, runs in finish just before a request's
// waiter is woken (internal/leash/request's tests check that the vault's
// response body is already zero then).
var finishHook func()
