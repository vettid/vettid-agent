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

// The user manager's pid and start time are optional, canonical, come
// together, and are never written empty or zero.
func TestResultManager(t *testing.T) {
	good := `{"v":1,"id":"x","uid":1001,"boot":"b","made":5,"result":"clear","reasons":[],"not_checked":[],"polkit":"124"`
	r, err := ParseResult([]byte(good + `,"manager_pid":812,"manager_start":98765}`))
	if err != nil || r.ManagerPID != 812 || r.ManagerStart != 98765 {
		t.Fatalf("%+v %v", r, err)
	}
	if b, _ := r.Marshal(); string(b) != good+`,"manager_pid":812,"manager_start":98765}` {
		t.Errorf("%s", b)
	}
	// The highest pid a manager can have is accepted.
	if r, err := ParseResult([]byte(good + `,"manager_pid":4194303,"manager_start":98765}`)); err != nil || r.ManagerPID != 4194303 {
		t.Errorf("the highest pid: %+v %v", r, err)
	}
	// With a detail the order is the struct's: detail first.
	d, err := ParseResult([]byte(good + `,"detail":"pid 7 (sleep)","manager_pid":812,"manager_start":98765}`))
	if err != nil || d.Detail != "pid 7 (sleep)" || d.ManagerPID != 812 {
		t.Errorf("%+v %v", d, err)
	}
	// Missing: none, and the bytes written have neither key.
	if r, err := ParseResult([]byte(good + `}`)); err != nil || r.ManagerPID != 0 || r.ManagerStart != 0 {
		t.Errorf("%+v %v", r, err)
	}
	if b, _ := (Result{ID: "x", Result: ResultClear}).Marshal(); strings.Contains(string(b), "manager") {
		t.Errorf("%s", b)
	}
	// Only a clear result names a manager.
	admin := `{"v":1,"id":"x","uid":1001,"boot":"b","made":5,"result":"admin","reasons":["polkit_grant:x"],"not_checked":[],"polkit":"124"`
	nc := `{"v":1,"id":"x","uid":1001,"boot":"b","made":5,"result":"not_checked","reasons":[],"not_checked":["bus"],"polkit":"124"`
	for name, bad := range map[string]string{
		"a manager on an admin result":      admin + `,"manager_pid":812,"manager_start":98765}`,
		"a manager on a not-checked result": nc + `,"manager_pid":812,"manager_start":98765}`,
	} {
		if _, err := ParseResult([]byte(bad)); err == nil {
			t.Errorf("%s accepted: %s", name, bad)
		}
	}
	for name, ok := range map[string]string{"admin": admin + `}`, "not checked": nc + `}`} {
		if _, err := ParseResult([]byte(ok)); err != nil {
			t.Errorf("%s without a manager refused: %v", name, err)
		}
	}
	for name, bad := range map[string]string{
		"only the pid":           good + `,"manager_pid":812}`,
		"only the start":         good + `,"manager_start":98765}`,
		"a zero pid":             good + `,"manager_pid":0,"manager_start":98765}`,
		"a zero start":           good + `,"manager_pid":812,"manager_start":0}`,
		"pid 1":                  good + `,"manager_pid":1,"manager_start":98765}`,
		"a negative pid":         good + `,"manager_pid":-5,"manager_start":98765}`,
		"a pid of PID_MAX_LIMIT": good + `,"manager_pid":4194304,"manager_start":98765}`,
		"a pid beyond pid_max":   good + `,"manager_pid":4194305,"manager_start":98765}`,
		"a string pid":           good + `,"manager_pid":"812","manager_start":98765}`,
		"a float pid":            good + `,"manager_pid":812.0,"manager_start":98765}`,
		"a null pid":             good + `,"manager_pid":null,"manager_start":98765}`,
		"a duplicate pid":        good + `,"manager_pid":812,"manager_pid":813,"manager_start":98765}`,
		"a duplicate start":      good + `,"manager_pid":812,"manager_start":98765,"manager_start":1}`,
		"reordered":              good + `,"manager_start":98765,"manager_pid":812}`,
		"before the detail":      good + `,"manager_pid":812,"manager_start":98765,"detail":"a"}`,
		"a negative start":       good + `,"manager_pid":812,"manager_start":-1}`,
	} {
		if _, err := ParseResult([]byte(bad)); err == nil {
			t.Errorf("%s accepted: %s", name, bad)
		}
	}
}

// The detail of rule_reaches_process: <path>:<line>, or <path>, in the
// alphabet of SafeDetail, at most MaxDetail bytes with the line, the path cut
// from the left first.
func TestReachDetail(t *testing.T) {
	if CodeRuleReachesProcess != "checker:rule_reaches_process" {
		t.Errorf("%s", CodeRuleReachesProcess)
	}
	long := "/" + strings.Repeat("d", 120) + "/50-a.rules"
	for _, tc := range []struct {
		path string
		line int
		want string
	}{
		{"/usr/share/polkit-1/rules.d/50-a.rules", 12, "/usr/share/polkit-1/rules.d/50-a.rules:12"},
		{"/etc/polkit-1/rules.d/.hidden.rules", 0, "/etc/polkit-1/rules.d/.hidden.rules"},
		{"/etc/a b(c)-d_e.rules", 3, "/etc/a b(c)-d_e.rules:3"},
		{"/etc/a\n\x1b[31m\xc3\xa9\"'$;|.rules", 1, "/etc/a???31m???????.rules:1"},
		{"", 0, ""},
		{long, 7, "..." + long[len(long)-91:] + ":7"},
		{long, 0, "..." + long[len(long)-93:]},
		{long, 123456, "..." + long[len(long)-86:] + ":123456"},
		{"/e/x.rules", 1, "/e/x.rules:1"},
	} {
		got := ReachDetail(tc.path, tc.line)
		if len(got) > MaxDetail || got != SafeDetail(got) {
			t.Errorf("%q: %q is not safe or too long", tc.path, got)
		}
		if tc.want != "" && got != tc.want {
			t.Errorf("%q:%d = %q, want %q", tc.path, tc.line, got, tc.want)
		}
	}
	// exactly 96 with the line, the end of the path kept
	got := ReachDetail(strings.Repeat("a", 200)+"/z.rules", 99)
	if len(got) != MaxDetail || !strings.HasSuffix(got, "/z.rules:99") {
		t.Errorf("%q", got)
	}
	// a result that carries it is accepted as canonical
	out, err := Result{ID: "i", UID: 1, Boot: "b", Result: ResultNotChecked, NotChecked: []string{CodeRuleReachesProcess}, Detail: ReachDetail("/etc/polkit-1/rules.d/50-a.rules", 2)}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if r, err := ParseResult(out); err != nil || r.Detail != "/etc/polkit-1/rules.d/50-a.rules:2" {
		t.Errorf("%+v %v", r, err)
	}
}
