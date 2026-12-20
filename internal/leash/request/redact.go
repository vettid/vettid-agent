package request

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// Item values must never reach a log or a formatted string by accident
// (AGENT-PLAN §4.7). Result, Item, Field and Use therefore format
// themselves, with every verb (%v, %+v, %#v, %s, %x, …), log
// themselves through slog, and marshal themselves to JSON, as a summary: ids, kinds and sizes, never a
// value, a note or an HMAC. Only the MCP layer reads the values, member
// by member.

// String summarises the field without its value.
func (f Field) String() string {
	return fmt.Sprintf("Field{field_id: %q, kind: %q, value: %s}", f.FieldID, f.Kind, redacted(f.Value))
}

// Format writes String for every verb.
func (f Field) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(f.String())) }

// LogValue logs the field without its value.
func (f Field) LogValue() slog.Value {
	return slog.GroupValue(slog.String("field_id", f.FieldID), slog.String("kind", f.Kind),
		slog.Int("value_bytes", len(f.Value)))
}

// String summarises the item without its values and notes.
func (it Item) String() string {
	return fmt.Sprintf("Item{item_id: %q, fields: %d, notes: %s}", it.ItemID, len(it.Fields), redacted(it.Notes))
}

// Format writes String for every verb.
func (it Item) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(it.String())) }

// LogValue logs the item without its values and notes.
func (it Item) LogValue() slog.Value {
	return slog.GroupValue(slog.String("item_id", it.ItemID), slog.Int("fields", len(it.Fields)))
}

// String summarises the use without its HMAC.
func (u Use) String() string {
	return fmt.Sprintf("Use{item_id: %q, field_id: %q, action: %q, result: %s}", u.ItemID, u.FieldID, u.Action, redacted(u.Result))
}

// Format writes String for every verb.
func (u Use) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(u.String())) }

// LogValue logs the use without its HMAC.
func (u Use) LogValue() slog.Value {
	return slog.GroupValue(slog.String("item_id", u.ItemID), slog.String("field_id", u.FieldID),
		slog.String("action", u.Action))
}

// String summarises the result without values.
func (r Result) String() string {
	switch {
	case r.Item != nil:
		return fmt.Sprintf("Result{op: %q, item: %s}", r.Op, r.Item.String())
	case r.Use != nil:
		return fmt.Sprintf("Result{op: %q, use: %s}", r.Op, r.Use.String())
	case r.Run != nil:
		return fmt.Sprintf("Result{op: %q, run: %s}", r.Op, r.Run.String())
	case r.Proxy != nil:
		return fmt.Sprintf("Result{op: %q, proxy: %s}", r.Op, r.Proxy.String())
	default:
		return fmt.Sprintf("Result{op: %q, catalog: %d items}", r.Op, len(r.Catalog))
	}
}

// Format writes String for every verb.
func (r Result) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(r.String())) }

// LogValue logs the result without values.
func (r Result) LogValue() slog.Value {
	attrs := []slog.Attr{slog.String("op", r.Op)}
	switch {
	case r.Item != nil:
		attrs = append(attrs, slog.Any("item", r.Item.LogValue()))
	case r.Use != nil:
		attrs = append(attrs, slog.Any("use", r.Use.LogValue()))
	case r.Run != nil:
		attrs = append(attrs, slog.Any("run", r.Run.LogValue()))
	case r.Proxy != nil:
		attrs = append(attrs, slog.Any("proxy", r.Proxy.LogValue()))
	default:
		attrs = append(attrs, slog.Int("catalog", len(r.Catalog)))
	}
	return slog.GroupValue(attrs...)
}

func redacted(b []byte) string {
	if b == nil {
		return "absent"
	}
	return fmt.Sprintf("[redacted, %d bytes]", len(b))
}

// MarshalJSON writes the field without its value (value_bytes instead):
// encoding/json must not print a value either. The MCP layer writes
// values itself, member by member.
func (f Field) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		FieldID    string `json:"field_id"`
		Label      string `json:"label"`
		Kind       string `json:"kind"`
		ValueBytes int    `json:"value_bytes"`
	}{f.FieldID, f.Label, f.Kind, len(f.Value)})
}

// MarshalJSON writes the item without its name, values and notes (as
// String).
func (it Item) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ItemID     string  `json:"item_id"`
		Category   string  `json:"category"`
		Fields     []Field `json:"fields"`
		NotesBytes int     `json:"notes_bytes"`
	}{it.ItemID, it.Category, it.Fields, len(it.Notes)})
}

// MarshalJSON writes the use without its HMAC.
func (u Use) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ItemID  string `json:"item_id"`
		FieldID string `json:"field_id"`
		Action  string `json:"action"`
	}{u.ItemID, u.FieldID, u.Action})
}

// String summarises the run's value without it.
func (v RunValue) String() string {
	return fmt.Sprintf("RunValue{item_id: %q, field_id: %q, value: %s}", v.ItemID, v.FieldID, redacted(v.Value))
}

// Format writes String for every verb.
func (v RunValue) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(v.String())) }

// String summarises a proxy's answer: the ids, the host and the time,
// and only the sizes of the header, the prefix and the value.
func (v ProxyValue) String() string {
	return fmt.Sprintf("ProxyValue{item_id: %q, field_id: %q, host: %q, expires_at: %s, header: %s, prefix: %s, value: %s}",
		v.ItemID, v.FieldID, v.Host, v.ExpiresAt.UTC().Format(time.RFC3339), redacted(v.Header), redacted(v.Prefix), redacted(v.Value))
}

// Format writes String for every verb.
func (v ProxyValue) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(v.String())) }

// LogValue logs the proxy's ids, host and sizes, never the header, the
// prefix or the value.
func (v ProxyValue) LogValue() slog.Value {
	return slog.GroupValue(slog.String("item_id", v.ItemID), slog.String("field_id", v.FieldID), slog.String("host", v.Host),
		slog.String("expires_at", v.ExpiresAt.UTC().Format(time.RFC3339)),
		slog.Int("header_bytes", len(v.Header)), slog.Int("prefix_bytes", len(v.Prefix)), slog.Int("value_bytes", len(v.Value)))
}

// MarshalJSON writes what LogValue logs.
func (v ProxyValue) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ItemID      string `json:"item_id"`
		FieldID     string `json:"field_id"`
		Host        string `json:"host"`
		ExpiresAt   string `json:"expires_at"`
		HeaderBytes int    `json:"header_bytes"`
		PrefixBytes int    `json:"prefix_bytes"`
		ValueBytes  int    `json:"value_bytes"`
	}{v.ItemID, v.FieldID, v.Host, v.ExpiresAt.UTC().Format(time.RFC3339), len(v.Header), len(v.Prefix), len(v.Value)})
}

// LogValue logs the run's ids and the value's size, never the value.
func (v RunValue) LogValue() slog.Value {
	return slog.GroupValue(slog.String("item_id", v.ItemID), slog.String("field_id", v.FieldID),
		slog.Int("value_bytes", len(v.Value)))
}

// MarshalJSON writes the ids and the value's size (value_bytes), never
// the value.
func (v RunValue) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ItemID     string `json:"item_id"`
		FieldID    string `json:"field_id"`
		ValueBytes int    `json:"value_bytes"`
	}{v.ItemID, v.FieldID, len(v.Value)})
}
