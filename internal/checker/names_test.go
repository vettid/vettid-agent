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
