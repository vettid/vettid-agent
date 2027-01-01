//go:build linux

package busask

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// roundTrip sends a body through godbus's own message encoder and decoder,
// as the connection would receive it, so the Go types the decoders check are
// the ones a real reply gives.
func roundTrip(t *testing.T, body ...any) []any {
	t.Helper()
	msg := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(uint32(1)),
	}, Body: body}
	msg.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(body...))
	var buf bytes.Buffer
	if err := msg.EncodeTo(&buf, binary.LittleEndian); err != nil {
		t.Fatal(err)
	}
	got, err := dbus.DecodeMessage(&buf)
	if err != nil {
		t.Fatal(err)
	}
	return got.Body
}

type sessRow struct {
	ID   string
	UID  uint32
	User string
	Seat string
	Path dbus.ObjectPath
}

func goodSessions() []sessRow {
	return []sessRow{
		{"2", 1000, "al", "seat0", "/org/freedesktop/login1/session/_32"},
		{"c1", 1001, "bo", "", "/org/freedesktop/login1/session/_3c1"},
	}
}

func TestDecodeSessions(t *testing.T) {
	got, err := decodeSessions(roundTrip(t, goodSessions()))
	if err != nil || len(got) != 2 || got[0] != (Session{"2", 1000, "seat0", "/org/freedesktop/login1/session/_32"}) || got[1].Seat != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := decodeSessions(roundTrip(t, []sessRow{})); err != nil || len(got) != 0 {
		t.Errorf("an empty list: %+v %v", got, err)
	}
	bad := map[string]func([]sessRow) []any{
		"id with a slash":    func(r []sessRow) []any { r[0].ID = "a/b"; return []any{r} },
		"empty id":           func(r []sessRow) []any { r[0].ID = ""; return []any{r} },
		"a path elsewhere":   func(r []sessRow) []any { r[0].Path = "/org/freedesktop/login1/user/_1000"; return []any{r} },
		"a long user":        func(r []sessRow) []any { r[0].User = strings.Repeat("a", MaxString+1); return []any{r} },
		"two bodies":         func(r []sessRow) []any { return []any{r, r} },
		"no body":            func(r []sessRow) []any { return nil },
		"a string, not rows": func(r []sessRow) []any { return []any{"x"} },
	}
	for name, f := range bad {
		if _, err := decodeSessions(roundTrip(t, f(goodSessions())...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the wrong signature: a(sussu) is five fields of other types
	type wrong struct {
		ID   string
		UID  int32 // not uint32
		User string
		Seat string
		Path dbus.ObjectPath
	}
	if _, err := decodeSessions(roundTrip(t, []wrong{{"2", 1000, "al", "", "/org/freedesktop/login1/session/_32"}})); !errors.Is(err, ErrBadReply) {
		t.Errorf("a signed uid: %v", err)
	}
	type short struct {
		ID  string
		UID uint32
	}
	if _, err := decodeSessions(roundTrip(t, []short{{"2", 1}})); !errors.Is(err, ErrBadReply) {
		t.Errorf("two fields: %v", err)
	}
	// too many entries
	big := make([]sessRow, MaxSessions+1)
	for i := range big {
		big[i] = sessRow{fmt.Sprint("s", i), 1, "u", "", "/org/freedesktop/login1/session/_3x"}
	}
	if _, err := decodeSessions(roundTrip(t, big)); !errors.Is(err, ErrBadReply) {
		t.Errorf("%d entries: %v", len(big), err)
	}
}

type actRow struct {
	ID, Desc, Msg, Vendor, URL, Icon string
	Any, Inactive, Active            uint32
	Ann                              map[string]string
}

func goodActions() []actRow {
	return []actRow{
		{"org.example.a", "d", "m", "v", "u", "i", 2, 2, 2, map[string]string{
			"org.freedesktop.policykit.exec.path":  "/usr/bin/x",
			"org.freedesktop.policykit.exec.argv1": "--y",
			"org.freedesktop.policykit.imply":      "org.example.b  org.example.c",
			"other":                                "z",
		}},
		{"org.example.b", "", "", "", "", "", 5, 5, 0, map[string]string{}},
	}
}

func TestDecodeActions(t *testing.T) {
	got, err := decodeActions(roundTrip(t, goodActions()))
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	a := got["org.example.a"]
	if a.Any != admincheck.AuthAdmin || a.ExecPath != "/usr/bin/x" || a.ExecArgv1 != "--y" ||
		len(a.Implies) != 2 || a.Implies[0] != "org.example.b" || a.Implies[1] != "org.example.c" {
		t.Errorf("%+v", a)
	}
	if b := got["org.example.b"]; b.Any != admincheck.Yes || b.Active != admincheck.No {
		t.Errorf("%+v", b)
	}
	for _, c := range []struct {
		n    uint32
		want admincheck.Default
	}{{0, admincheck.No}, {1, admincheck.AuthSelf}, {2, admincheck.AuthAdmin}, {3, admincheck.AuthSelfKeep}, {4, admincheck.AuthAdminKeep}, {5, admincheck.Yes}} {
		if d, ok := implicit(c.n); !ok || d != c.want {
			t.Errorf("%d: %v", c.n, d)
		}
	}
	bad := map[string]func([]actRow) []any{
		"unknown default 6":  func(r []actRow) []any { r[0].Any = 6; return []any{r} },
		"unknown default 99": func(r []actRow) []any { r[0].Active = 99; return []any{r} },
		"empty id":           func(r []actRow) []any { r[0].ID = ""; return []any{r} },
		"duplicate id":       func(r []actRow) []any { r[1].ID = r[0].ID; return []any{r} },
		"a huge description": func(r []actRow) []any { r[0].Desc = strings.Repeat("d", MaxText+1); return []any{r} },
		"too many annotations": func(r []actRow) []any {
			for i := 0; i <= MaxAnnotations; i++ {
				r[0].Ann[fmt.Sprint("k", i)] = "v"
			}
			return []any{r}
		},
	}
	for name, f := range bad {
		if _, err := decodeActions(roundTrip(t, f(goodActions())...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the wrong signature: defaults as strings
	type wrong struct {
		ID, Desc, Msg, Vendor, URL, Icon string
		Any, Inactive, Active            string
		Ann                              map[string]string
	}
	if _, err := decodeActions(roundTrip(t, []wrong{{ID: "x", Any: "yes", Ann: map[string]string{}}})); !errors.Is(err, ErrBadReply) {
		t.Errorf("defaults as strings: %v", err)
	}
	// annotations as a{sv}
	type wrong2 struct {
		ID, Desc, Msg, Vendor, URL, Icon string
		Any, Inactive, Active            uint32
		Ann                              map[string]dbus.Variant
	}
	if _, err := decodeActions(roundTrip(t, []wrong2{{ID: "x", Any: 1, Inactive: 1, Active: 1, Ann: map[string]dbus.Variant{}}})); !errors.Is(err, ErrBadReply) {
		t.Errorf("annotations as a{sv}: %v", err)
	}
	if _, err := decodeActions(roundTrip(t, []string{"a"})); !errors.Is(err, ErrBadReply) {
		t.Errorf("not structs: %v", err)
	}
	big := make([]actRow, MaxActions+1)
	for i := range big {
		big[i] = actRow{ID: fmt.Sprint("a", i), Any: 1, Inactive: 1, Active: 1, Ann: map[string]string{}}
	}
	if _, err := decodeActions(roundTrip(t, big)); !errors.Is(err, ErrBadReply) {
		t.Errorf("%d actions: %v", len(big), err)
	}
}

type checkRow struct {
	Auth, Chal bool
	Details    map[string]string
}

func TestDecodeCheck(t *testing.T) {
	for _, c := range []struct {
		in   checkRow
		want CheckReply
	}{
		{checkRow{true, false, map[string]string{}}, CheckReply{Authorized: true}},
		{checkRow{false, true, map[string]string{"polkit.retains_authorization_after_challenge": "true"}}, CheckReply{Challenge: true}},
		{checkRow{true, false, map[string]string{tmpAuthKey: "tmpauthz1"}}, CheckReply{Authorized: true, Temporary: true}},
		{checkRow{false, false, map[string]string{}}, CheckReply{}},
	} {
		got, err := decodeCheck(roundTrip(t, c.in))
		if err != nil || got != c.want {
			t.Errorf("%+v: %+v %v", c.in, got, err)
		}
	}
	for name, body := range map[string][]any{
		"both true":  {checkRow{true, true, map[string]string{}}},
		"two bodies": {checkRow{}, checkRow{}},
		"a bool":     {true},
		"no body":    nil,
		"details as a{sv}": {struct {
			A, B bool
			C    map[string]dbus.Variant
		}{true, false, map[string]dbus.Variant{}}},
		"three bools": {struct{ A, B, C bool }{true, false, false}},
		"an int for a bool": {struct {
			A, B int32
			C    map[string]string
		}{1, 0, map[string]string{}}},
	} {
		if _, err := decodeCheck(roundTrip(t, body...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
	many := map[string]string{}
	for i := 0; i <= MaxAnnotations; i++ {
		many[fmt.Sprint("k", i)] = "v"
	}
	if _, err := decodeCheck(roundTrip(t, checkRow{true, false, many})); !errors.Is(err, ErrBadReply) {
		t.Errorf("many details: %v", err)
	}
}

func TestDecodeStringProp(t *testing.T) {
	if s, err := decodeStringProp(roundTrip(t, dbus.MakeVariant("124"))); err != nil || s != "124" {
		t.Errorf("%q %v", s, err)
	}
	for name, body := range map[string][]any{
		"an int":         {dbus.MakeVariant(uint32(124))},
		"not a variant":  {"124"},
		"two":            {dbus.MakeVariant("1"), dbus.MakeVariant("2")},
		"none":           nil,
		"a long string":  {dbus.MakeVariant(strings.Repeat("1", MaxString+1))},
		"an object path": {dbus.MakeVariant(dbus.ObjectPath("/a"))},
	} {
		if _, err := decodeStringProp(roundTrip(t, body...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecodeNames(t *testing.T) {
	if l, err := decodeNames(roundTrip(t, []string{"a.b", "c.d"})); err != nil || len(l) != 2 {
		t.Errorf("%v %v", l, err)
	}
	for name, body := range map[string][]any{
		"an int": {uint32(1)},
		"two":    {[]string{}, []string{}},
	} {
		if _, err := decodeNames(roundTrip(t, body...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMapErr(t *testing.T) {
	for name, want := range map[string]error{
		"org.freedesktop.login1.NoSuchSession":      ErrNoSuchSession,
		"org.freedesktop.login1.NoSuchUser":         ErrNoSuchUser,
		"org.freedesktop.DBus.Error.NameHasNoOwner": ErrNoOwner,
	} {
		if got := mapErr(dbus.Error{Name: name}); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	other := dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"}
	if got := mapErr(other); errors.Is(got, ErrNoSuchSession) || got == nil {
		t.Errorf("%v", got)
	}
	if !isNoService(dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}) || isNoService(other) {
		t.Error("isNoService")
	}
}

func TestOkSessionID(t *testing.T) {
	for s, want := range map[string]bool{"1": true, "c12": true, "a_b": true, "": false, "a b": false, "a/b": false, "é": false, strings.Repeat("a", 65): false} {
		if okSessionID(s) != want {
			t.Errorf("%q", s)
		}
	}
}

// godbus's own coder refuses a string that is not UTF-8, or has a NUL, so a
// real reply never gets as far as the decoders; they refuse it too, for a reply that
// reached them some other way (a seam test, a later godbus).
func TestNonUTF8IsRefusedTwice(t *testing.T) {
	msg := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldReplySerial: dbus.MakeVariant(uint32(1)),
	}, Body: []any{"a\xffb"}}
	msg.Headers[dbus.FieldSignature] = dbus.MakeVariant(dbus.SignatureOf(msg.Body...))
	var buf bytes.Buffer
	if err := msg.EncodeTo(&buf, binary.LittleEndian); err == nil {
		t.Error("godbus encoded a string that is not UTF-8")
	}
	bad := "a\xffb"
	ses := [][]any{{"2", uint32(1), bad, "", dbus.ObjectPath("/org/freedesktop/login1/session/_32")}}
	if _, err := decodeSessions([]any{ses}); !errors.Is(err, ErrBadReply) {
		t.Errorf("sessions: %v", err)
	}
	ses[0][2], ses[0][3] = "u", bad
	if _, err := decodeSessions([]any{ses}); !errors.Is(err, ErrBadReply) {
		t.Errorf("sessions' seat: %v", err)
	}
	act := func(id, desc string, ann map[string]string) []any {
		return []any{[][]any{{id, desc, "", "", "", "", uint32(1), uint32(1), uint32(1), ann}}}
	}
	if _, err := decodeActions(act("org.x", "d", map[string]string{})); err != nil {
		t.Fatalf("the control: %v", err)
	}
	for name, body := range map[string][]any{
		"id":         act(bad, "d", map[string]string{}),
		"text":       act("org.x", bad, map[string]string{}),
		"annotation": act("org.x", "d", map[string]string{"k": bad}),
		"key":        act("org.x", "d", map[string]string{bad: "v"}),
		"NUL":        act("org.\x00x", "d", map[string]string{}),
	} {
		if _, err := decodeActions(body); !errors.Is(err, ErrBadReply) {
			t.Errorf("action %s: %v", name, err)
		}
	}
	if _, err := decodeCheck([]any{[]any{true, false, map[string]string{"k": bad}}}); !errors.Is(err, ErrBadReply) {
		t.Errorf("check: %v", err)
	}
	if _, err := decodeStringProp([]any{dbus.MakeVariant(bad)}); !errors.Is(err, ErrBadReply) {
		t.Errorf("property: %v", err)
	}
	if _, err := decodeNames([]any{[]string{bad}}); !errors.Is(err, ErrBadReply) {
		t.Errorf("names: %v", err)
	}
}

func TestDecodeUint32Prop(t *testing.T) {
	if n, err := decodeUint32Prop(roundTrip(t, dbus.MakeVariant(uint32(1825)))); err != nil || n != 1825 {
		t.Errorf("%d %v", n, err)
	}
	for name, body := range map[string][]any{
		"a string": {dbus.MakeVariant("1")}, "an int32": {dbus.MakeVariant(int32(1))}, "not a variant": {uint32(1)}, "none": nil,
	} {
		if _, err := decodeUint32Prop(roundTrip(t, body...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type displayRow struct {
	ID   string
	Path dbus.ObjectPath
}

func TestDecodeDisplayProp(t *testing.T) {
	for name, c := range map[string]struct {
		row  displayRow
		want string
	}{
		"a session": {displayRow{"c2", "/org/freedesktop/login1/session/_3c2"}, "c2"},
		"none":      {displayRow{"", "/"}, ""},
	} {
		if got, err := decodeDisplayProp(roundTrip(t, dbus.MakeVariant(c.row))); err != nil || got != c.want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	for name, body := range map[string][]any{
		"an id with no path": {dbus.MakeVariant(displayRow{"c2", "/"})},
		"a path with no id":  {dbus.MakeVariant(displayRow{"", "/org/freedesktop/login1/session/_3c2"})},
		"a path elsewhere":   {dbus.MakeVariant(displayRow{"c2", "/org/freedesktop/login1/user/_1000"})},
		"a bad id":           {dbus.MakeVariant(displayRow{"c 2", "/org/freedesktop/login1/session/_3c2"})},
		"a string":           {dbus.MakeVariant("c2")},
		"not a variant":      {displayRow{"", "/"}},
		"none":               nil,
		"a struct of three":  {dbus.MakeVariant(struct{ A, B, C string }{"c2", "", ""})},
	} {
		if _, err := decodeDisplayProp(roundTrip(t, body...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDecodeSeatProp(t *testing.T) {
	for name, c := range map[string]struct {
		row  displayRow
		want string
	}{
		"a seat": {displayRow{"seat0", "/org/freedesktop/login1/seat/seat0"}, "seat0"},
		"none":   {displayRow{"", "/"}, ""},
	} {
		if got, err := decodeSeatProp(roundTrip(t, dbus.MakeVariant(c.row))); err != nil || got != c.want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	for name, body := range map[string][]any{
		"an id with no path": {dbus.MakeVariant(displayRow{"seat0", "/"})},
		"a path with no id":  {dbus.MakeVariant(displayRow{"", "/org/freedesktop/login1/seat/seat0"})},
		"a path elsewhere":   {dbus.MakeVariant(displayRow{"seat0", "/org/freedesktop/login1/session/_31"})},
		"a string":           {dbus.MakeVariant("seat0")},
		"not a variant":      {displayRow{"", "/"}},
		"none":               nil,
	} {
		if _, err := decodeSeatProp(roundTrip(t, body...)); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the session's path is the one the list gave
	if _, err := (&dbusBus{}).SessionSeat(context.Background(), Session{ID: "1", Path: "/elsewhere"}); !errors.Is(err, ErrBadReply) {
		t.Errorf("a path that is no session's: %v", err)
	}
}

// A long description (a translation) is allowed; a long id or annotation is
// not.
func TestActionTextLimits(t *testing.T) {
	long := strings.Repeat("d", MaxString*4)
	rows := goodActions()
	rows[0].Desc, rows[0].Msg, rows[0].Vendor, rows[0].URL, rows[0].Icon = long, long, long, long, long
	if _, err := decodeActions(roundTrip(t, rows)); err != nil {
		t.Errorf("long free text: %v", err)
	}
	rows = goodActions()
	rows[0].Desc = strings.Repeat("d", MaxText+1)
	if _, err := decodeActions(roundTrip(t, rows)); !errors.Is(err, ErrBadReply) {
		t.Errorf("text past MaxText: %v", err)
	}
	rows = goodActions()
	rows[0].ID = strings.Repeat("i", MaxString+1)
	if _, err := decodeActions(roundTrip(t, rows)); !errors.Is(err, ErrBadReply) {
		t.Errorf("a long id: %v", err)
	}
}

func TestVanishedObjects(t *testing.T) {
	for name, want := range map[string]error{
		"org.freedesktop.DBus.Error.UnknownObject":    ErrNoSuchSession,
		"org.freedesktop.DBus.Error.UnknownInterface": ErrNoSuchSession,
		"org.freedesktop.DBus.Error.UnknownMethod":    ErrNoSuchSession,
	} {
		if got := vanished(dbus.Error{Name: name}, ErrNoSuchSession); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	other := dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"}
	if got := vanished(other, ErrNoSuchSession); errors.Is(got, ErrNoSuchSession) {
		t.Error("AccessDenied read as a vanished session")
	}
	if vanished(nil, ErrNoSuchSession) != nil {
		t.Error("nil")
	}
}

// Every malformed row or body is refused, each in its own way: the number of
// fields, the type of each field, the body's shape.
func TestDecodeActionsMalformedRows(t *testing.T) {
	u := uint32(1)
	row := func() []any {
		return []any{"org.x", "d", "m", "v", "u", "i", u, u, u, map[string]string{}}
	}
	rows := func(r ...[]any) []any { return []any{r} }
	if _, err := decodeActions(rows(row())); err != nil {
		t.Fatalf("the control: %v", err)
	}
	with := func(i int, v any) []any { r := row(); r[i] = v; return r }
	bad := map[string][]any{
		"no body":          nil,
		"two bodies":       {[][]any{row()}, [][]any{row()}},
		"not rows":         {"x"},
		"nine fields":      rows(row()[:9]),
		"eleven fields":    rows(append(row(), "extra")),
		"an empty row":     rows([]any{}),
		"a nil row":        rows(nil),
		"good then short":  rows(row(), row()[:9]),
		"good then 11":     rows(row(), append(row(), u)),
		"good then a type": rows(row(), with(6, "1")),
	}
	for i := 0; i < 6; i++ {
		bad[fmt.Sprint("string field ", i, " is a number")] = rows(with(i, u))
	}
	for i := 6; i < 9; i++ {
		bad[fmt.Sprint("default ", i, " is a string")] = rows(with(i, "2"))
		bad[fmt.Sprint("default ", i, " is an int32")] = rows(with(i, int32(2)))
		bad[fmt.Sprint("default ", i, " is unknown")] = rows(with(i, uint32(6)))
	}
	bad["annotations are a{sv}"] = rows(with(9, map[string]dbus.Variant{}))
	bad["annotations are nil"] = rows(with(9, nil))
	for name, body := range bad {
		if got, err := decodeActions(body); !errors.Is(err, ErrBadReply) {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}
