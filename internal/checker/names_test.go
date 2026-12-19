package checker

import (
	"strings"
	"testing"
)

func TestRequestIsExact(t *testing.T) {
	id := strings.Repeat("ab", 16)
	if !RequestOK(id, RequestBody(id)) || string(RequestBody(id)) != `{"v":1,"id":"`+id+`"}` {
		t.Fatalf("%s", RequestBody(id))
	}
	for _, b := range []string{
		`{"v":1,"id":"` + id + `"}` + "\n", ` {"v":1,"id":"` + id + `"}`, `{"id":"` + id + `","v":1}`,
		`{"v":1,"id":"` + strings.Repeat("cd", 16) + `"}`, `{"v":2,"id":"` + id + `"}`, ``,
	} {
		if RequestOK(id, []byte(b)) {
			t.Errorf("accepted %q", b)
		}
	}
	for _, n := range []string{"", id[:31], id + "0", strings.ToUpper(id), strings.Repeat("g", 32), "../" + id[:29]} {
		if ValidID(n) {
			t.Errorf("valid id %q", n)
		}
	}
	if !ValidID(id) {
		t.Error("a valid id refused")
	}
}

func TestResultIsStrict(t *testing.T) {
	good := `{"v":1,"id":"x","uid":1001,"boot":"b","made":5,"result":"not_checked","reasons":[],"not_checked":["checker:no_bus"],"polkit":""}`
	r, err := ParseResult([]byte(good))
	if err != nil || r.UID != 1001 || r.Result != ResultNotChecked || r.NotChecked[0] != CodeNoBus {
		t.Fatalf("%+v %v", r, err)
	}
	bad := []string{
		``, `[]`, `null`, good + " {}", good + "x", good[:len(good)-1],
		strings.Replace(good, `"v":1`, `"v":2`, 1),
		strings.Replace(good, `"result":"not_checked"`, `"result":"fine"`, 1),
		strings.Replace(good, `"polkit":""`, `"polkit":"1","extra":1`, 1),
		strings.Replace(good, `,"polkit":""`, ``, 1),
		strings.Replace(good, `"uid":1001`, `"uid":-1`, 1),
		strings.Replace(good, `"reasons":[]`, `"reasons":null`, 1),
		strings.Replace(good, `"uid":1001`, `"uid":"1001"`, 1),
	}
	for _, b := range bad {
		if _, err := ParseResult([]byte(b)); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
	out, _ := Result{ID: "i", Result: ResultClear}.Marshal()
	if !strings.Contains(string(out), `"reasons":[]`) || !strings.Contains(string(out), `"not_checked":[]`) {
		t.Errorf("%s", out)
	}
	if _, err := ParseResult(out); err != nil {
		t.Error(err)
	}
}

func TestRecordRules(t *testing.T) {
	r := Record{}.Next("b", "d", "m", 10)
	if r != (Record{Boot: "b", Digest: "d", Meta: "m", FirstSeen: 10}) {
		t.Fatalf("%+v", r)
	}
	if r.Next("b", "d", "m", 99) != r {
		t.Error("the same digests moved first_seen")
	}
	for _, n := range []Record{r.Next("b2", "d", "m", 20), r.Next("b", "d2", "m", 20), r.Next("b", "d", "m2", 20)} {
		if n.FirstSeen != 20 {
			t.Errorf("a change did not reset first_seen: %+v", n)
		}
	}
	if r.Next("b", "d", "m", 5).FirstSeen != 5 {
		t.Error("a first_seen from the future was trusted")
	}
	if ok, wait := r.Loaded(10+Settle-1, false); ok || wait != 1 {
		t.Errorf("before 2 s: %v %d", ok, wait)
	}
	if ok, _ := r.Loaded(10+Settle, false); !ok {
		t.Error("after 2 s")
	}
	if ok, _ := r.Loaded(10, true); !ok {
		t.Error("(a) did not load at once")
	}
}

// The result parser is the one gate between admin and clear: whatever is not
// byte-identical to the checker's own encoding is refused.
func TestResultMustBeCanonical(t *testing.T) {
	const good = `{"v":1,"id":"x","uid":1001,"boot":"b","made":5,"result":"not_checked","reasons":[],"not_checked":["checker:no_bus"],"polkit":""}`
	if _, err := ParseResult([]byte(good)); err != nil {
		t.Fatal(err)
	}
	admin := `{"v":1,"id":"x","uid":1001,"boot":"b","made":5,"result":"admin","reasons":["polkit:x"],"not_checked":[],"polkit":""}`
	if _, err := ParseResult([]byte(admin)); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]string{
		"trailing bytes":      good + "}",
		"trailing newline":    good + "\n",
		"a duplicate key":     strings.Replace(admin, `"polkit":""`, `"polkit":"","result":"clear"`, 1),
		"duplicate first":     strings.Replace(admin, `"v":1,`, `"v":1,"result":"clear",`, 1),
		"a case-folded key":   strings.Replace(good, `"result"`, `"Result"`, 1),
		"another key case":    strings.Replace(good, `"made"`, `"MADE"`, 1),
		"whitespace":          strings.Replace(good, `"v":1,`, `"v": 1,`, 1),
		"leading whitespace":  " " + good,
		"reordered keys":      `{"id":"x","v":1,"uid":1001,"boot":"b","made":5,"result":"not_checked","reasons":[],"not_checked":["checker:no_bus"],"polkit":""}`,
		"an unknown field":    strings.Replace(good, `"polkit":""`, `"polkit":"","more":1`, 1),
		"a number as 1.0":     strings.Replace(good, `"uid":1001`, `"uid":1001.0`, 1),
		"a number as 1e3":     strings.Replace(good, `"made":5`, `"made":5e0`, 1),
		"a number with plus":  strings.Replace(good, `"made":5`, `"made":+5`, 1),
		"a leading zero":      strings.Replace(good, `"made":5`, `"made":05`, 1),
		"an escaped letter":   strings.Replace(good, `"id":"x"`, `"id":"\u0078"`, 1),
		"a different escape":  strings.Replace(good, `"boot":"b"`, `"boot":"\u0062"`, 1),
		"a null list":         strings.Replace(good, `"reasons":[]`, `"reasons":null`, 1),
		"spaces in the lists": strings.Replace(good, `"reasons":[]`, `"reasons":[ ]`, 1),
	} {
		if r, err := ParseResult([]byte(b)); err == nil {
			t.Errorf("%s accepted as %+v", name, r)
		}
	}
}

func TestRecordAndTimeoutsMustBeCanonical(t *testing.T) {
	rec := Record{Boot: "b", Digest: "d", Meta: "m", FirstSeen: 7}
	b, _ := rec.Marshal()
	if got, err := ParseRecord(b); err != nil || got != rec {
		t.Fatalf("%v %v", got, err)
	}
	to := Timeouts{Boot: "b", Count: 2}
	tb, _ := to.Marshal()
	if got, err := ParseTimeouts(tb); err != nil || got != to {
		t.Fatalf("%v %v", got, err)
	}
	s := string(b)
	for name, v := range map[string]string{
		"trailing bytes": s + "}", "whitespace": strings.Replace(s, `"boot":`, `"boot": `, 1), "case": strings.Replace(s, `"digest"`, `"Digest"`, 1),
		"reordered": `{"digest":"d","boot":"b","meta":"m","first_seen":7}`, "unknown": strings.Replace(s, `}`, `,"x":1}`, 1),
		"duplicate": strings.Replace(s, `"first_seen":7`, `"first_seen":7,"first_seen":8`, 1),
		"a float":   strings.Replace(s, `"first_seen":7`, `"first_seen":7.0`, 1), "empty": "",
	} {
		if _, err := ParseRecord([]byte(v)); err == nil {
			t.Errorf("record: %s accepted", name)
		}
	}
	s = string(tb)
	for name, v := range map[string]string{
		"trailing bytes": s + " ", "case": strings.Replace(s, `"count"`, `"Count"`, 1), "reordered": `{"count":2,"boot":"b"}`,
		"unknown": strings.Replace(s, `}`, `,"x":1}`, 1), "duplicate": strings.Replace(s, `"count":2`, `"count":2,"count":3`, 1),
		"a float": strings.Replace(s, `"count":2`, `"count":2.0`, 1), "whitespace": strings.Replace(s, `:`, `: `, 1),
	} {
		if _, err := ParseTimeouts([]byte(v)); err == nil {
			t.Errorf("timeouts: %s accepted", name)
		}
	}
}

// The detail is optional, canonical, and never written empty.
func TestResultDetail(t *testing.T) {
	good := `{"v":1,"id":"x","uid":1001,"boot":"b","made":5,"result":"not_checked","reasons":[],"not_checked":["checker:groups_differ"],"polkit":""`
	r, err := ParseResult([]byte(good + `,"detail":"pid 7 (sleep)"}`))
	if err != nil || r.Detail != "pid 7 (sleep)" {
		t.Fatalf("%+v %v", r, err)
	}
	if b, _ := r.Marshal(); string(b) != good+`,"detail":"pid 7 (sleep)"}` {
		t.Errorf("%s", b)
	}
	if r, err := ParseResult([]byte(good + `}`)); err != nil || r.Detail != "" {
		t.Errorf("%+v %v", r, err)
	}
	for _, bad := range []string{good + `,"detail":""}`, good + `,"detail":"a","detail":"b"}`, good + `,"detail":5}`, good + `,"detail":null}`, good + `,"extra":"a"}`} {
		if _, err := ParseResult([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
