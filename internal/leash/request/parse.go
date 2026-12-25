package request

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vms/envelope"
)

var errParse = errors.New("request: the answer does not have the expected shape")

// errWithheld: the answer is the vault's cached copy, without the value
// (VAULT-MESSAGING 0.92.0 §8.2, §10.11): the request was handled, and is
// to be asked again as a new request.
var errWithheld = errors.New("request: the answer withheld the value")

// parse reads an ok answer to e's request (VAULT-MESSAGING §10.11). It
// checks that the answer is about what was asked: the same item, only
// the fields asked for, the same field and action. Values stay JSON text
// in byte slices of their own (encoding/json copies a RawMessage), never
// Go strings; on an error they are zeroed.
func parse(e *entry, body json.RawMessage) (*Result, error) {
	// "withheld": true marks the vault's cached copy (§8.2, 0.92.0; owner
	// decision a, GC #15273), whatever else the answer carries, for every
	// op: nothing of it is read. A live answer never carries the member,
	// so any other value of it, or a second one, is not an answer. Only
	// the exact name counts: "Withheld" is another member, which an op
	// that refuses unknown members refuses (item.proxy). The member's
	// text is a part of body, not a copy.
	var withheld []byte
	n := 0
	if !eachMember(body, func(key, raw []byte) {
		if string(key) == "withheld" {
			withheld, n = raw, n+1
		}
	}) {
		return nil, errParse
	}
	switch {
	case n == 0:
	case n == 1 && bytes.Equal(withheld, []byte("true")):
		return nil, errWithheld
	default:
		return nil, errParse
	}
	switch e.op {
	case OpCatalog:
		var b struct {
			Items *[]CatalogItem `json:"items"`
		}
		if json.Unmarshal(body, &b) != nil || b.Items == nil {
			return nil, errParse
		}
		for i := range *b.Items {
			it := &(*b.Items)[i]
			if !envelope.ValidULID(it.ItemID) {
				return nil, errParse
			}
			// A way that is not a short lower-case name, or a repeated
			// one, is left out, and at most maxWays are kept (chosen; not
			// in the spec), as for way_not_allowed; a list left empty
			// stays an empty list, not absent. A program's env is never
			// null.
			if it.Ways != nil {
				it.Ways = cleanWays(it.Ways)
			}
			for j := range it.Programs {
				if it.Programs[j].Env == nil {
					it.Programs[j].Env = []string{}
				}
			}
			if !it.FoldersRefused {
				it.Folders, it.FoldersRefused = checkFolders(it.Folders)
			}
		}
		items := *b.Items
		if items == nil {
			items = []CatalogItem{}
		}
		return &Result{Op: OpCatalog, Catalog: items}, nil
	case OpGet:
		// Unmarked, a field without `value` marks the copy too (§8.2's
		// backstop: an agent's answer has `value` in every field).
		it := &Item{}
		res := &Result{Op: OpGet, Item: it}
		if err := json.Unmarshal(body, it); err != nil || !validItem(e, it) {
			res.Wipe()
			return nil, errParse
		}
		for _, f := range it.Fields {
			if f.Value == nil {
				res.Wipe()
				return nil, errWithheld
			}
		}
		return res, nil
	case OpUse:
		var b struct {
			ItemID  string          `json:"item_id"`
			FieldID string          `json:"field_id"`
			Action  string          `json:"action"`
			Result  json.RawMessage `json:"result"`
		}
		if json.Unmarshal(body, &b) != nil || b.ItemID != e.itemID || b.FieldID != e.fieldID || b.Action != "hmac-sha256" {
			clear(b.Result)
			return nil, errParse
		}
		mac, ok := base64Bytes(b.Result)
		clear(b.Result)
		if !ok || len(mac) != 32 {
			clear(mac)
			return nil, errParse
		}
		return &Result{Op: OpUse, Use: &Use{ItemID: b.ItemID, FieldID: b.FieldID, Action: b.Action, Result: mac}}, nil
	case OpRun:
		return parseRun(e, body)
	case OpProxy:
		return parseProxy(e, body)
	}
	return nil, errParse
}

// validItem checks item.get's answer against the request; notes sent
// with fields asked for (which §10.11 rules out) are zeroed and dropped.
// A field without `value` passes here (the caller takes it for the cached
// copy); a `null` value does not.
func validItem(e *entry, it *Item) bool {
	if it.ItemID != e.itemID || it.Fields == nil {
		return false
	}
	asked := map[string]bool{}
	for _, f := range e.fields {
		asked[f] = true
	}
	seen := map[string]bool{}
	for i := range it.Fields {
		f := &it.Fields[i]
		if !fieldIDRE.MatchString(f.FieldID) || seen[f.FieldID] || len(e.fields) > 0 && !asked[f.FieldID] {
			return false
		}
		seen[f.FieldID] = true
		switch {
		case f.Value == nil:
		case f.Value[0] != '"' && f.Value[0] != '{':
			return false
		}
	}
	switch {
	case it.Notes == nil:
	case bytes.Equal(it.Notes, []byte("null")):
		it.Notes = nil
	case len(e.fields) > 0:
		clear(it.Notes)
		it.Notes = nil
	case it.Notes[0] != '"':
		return false
	}
	return true
}

// base64Bytes decodes a JSON string of standard base64 (no escapes can
// occur in it) without making a Go string of it.
func base64Bytes(raw json.RawMessage) ([]byte, bool) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, false
	}
	in := raw[1 : len(raw)-1]
	out := make([]byte, base64.StdEncoding.DecodedLen(len(in)))
	n, err := base64.StdEncoding.Decode(out, in)
	if err != nil {
		clear(out)
		return nil, false
	}
	return out[:n], true
}

// checkFolders passes an item's folders on as the vault gave them, or,
// if the list breaks the vault's own rules (VAULT-MESSAGING §10.11: more
// than MaxFolders entries, a path that is not a valid entry's (the
// vault's itemspec.ValidFolderPath: absolute, clean, not a root, no
// element of only dots and spaces, no control or format character), or
// two equal to, under or above each other by §10.11's folded key, the
// vault's itemspec.FolderKey), none of them: an empty list, and refused
// true (AGENT-PLAN §4.9 "A run in a member folder, Windows", step 2).
// Nothing is dropped singly. No list stays none (a vault before 0.93.0).
func checkFolders(fs []CatalogFolder) ([]CatalogFolder, bool) {
	if fs == nil {
		return nil, false
	}
	if len(fs) > MaxFolders {
		return []CatalogFolder{}, true
	}
	keys := make([][]string, len(fs))
	for i, f := range fs {
		if !itemspec.ValidFolderPath(f.Path) {
			return []CatalogFolder{}, true
		}
		keys[i] = itemspec.FolderKey(f.Path)
	}
	for i := range keys {
		for j := range keys {
			if i != j && keyWithin(keys[i], keys[j]) {
				return []CatalogFolder{}, true
			}
		}
	}
	return fs, false
}

// keyWithin reports whether the folder key a is b's or lies under it,
// element by element.
func keyWithin(a, b []string) bool {
	return len(a) >= len(b) && slices.Equal(a[:len(b)], b)
}
