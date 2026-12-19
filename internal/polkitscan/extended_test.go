package polkitscan

import (
	"os"
	"path/filepath"
	"testing"
)

// Every use of the second parameter beyond the plain properties keeps the
// extended scan from saying None.
func TestExtendedRefusesEveryUseOfTheSubject(t *testing.T) {
	cases := map[string]string{
		"alias var":                     rule(`var s = subject; return;`),
		"alias let":                     rule(`let s = subject; return;`),
		"alias assignment":              rule(`var s; s = subject; return;`),
		"assign to the parameter":       rule(`subject = 1; return;`),
		"chained assignment":            rule(`var a, b; a = b = subject; return;`),
		"assign to a property":          rule(`subject.user = "x"; return;`),
		"compound assignment":           rule(`subject.user += "x"; return;`),
		"increment":                     rule(`subject.active++; return;`),
		"prefix increment":              rule(`++subject.active; return;`),
		"call a property":               rule(`subject.user(); return;`),
		"index a property":              rule(`var c = subject.user[0]; return;`),
		"pass to a function":            rule(`check(subject); return;`),
		"pass to polkit.log":            rule(`polkit.log(subject); return;`),
		"polkit.log with concatenation": rule(`polkit.log("s=" + subject); return;`),
		"pass to spawn":                 rule(`polkit.spawn(["x", subject]); return;`),
		"destructuring":                 rule(`var {isInGroup} = subject; return;`),
		"destructuring a name":          rule(`var {user} = subject; return;`),
		"destructuring an array":        rule(`var [a] = subject; return;`),
		"destructuring in the params":   `polkit.addRule(function (action, {isInGroup}) { return; });`,
		"destructuring in a callback":   rule(`[1].map(function ({a}, subject) { return a; }); return;`),
		"computed with a variable":      rule(`var k = "x"; var v = subject[k]; return;`),
		"computed with a literal":       rule(`var v = subject["user"]; return;`),
		"computed call":                 rule(`subject["isInGroup"]("x"); return;`),
		"with":                          rule(`with (subject) { var x = user; } return;`),
		"spread in an array":            rule(`var a = [...subject]; return;`),
		"spread in a call":              rule(`f(...subject); return;`),
		"typeof":                        rule(`if (typeof subject == "object") return;`),
		"in":                            rule(`if ("user" in subject) return;`),
		"instanceof":                    rule(`if (subject instanceof Object) return;`),
		"arguments":                     rule(`var s = arguments[1]; return;`),
		"function.arguments":            rule(`var s = f.arguments; return;`),
		"this":                          rule(`var s = this; return;`),
		"globalThis":                    rule(`var s = globalThis; return;`),
		"Object applied to it":          rule(`var k = Object.keys(subject); return;`),
		"Reflect applied to it":         rule(`var k = Reflect.get(subject, "isInGroup"); return;`),
		"returned":                      rule(`return subject;`),
		"as a condition":                rule(`if (subject) return;`),
		"ternary":                       rule(`var x = subject ? 1 : 2; return;`),
		"in an object":                  rule(`var o = {s: subject}; return;`),
		"in an array":                   rule(`var o = [subject]; return;`),
		"isInGroup":                     rule(`if (subject.isInGroup("x")) return;`),
		"isInNetGroup":                  rule(`if (subject.isInNetGroup("x")) return;`),
		"groups":                        rule(`var g = subject.groups; return;`),
		"pid":                           rule(`var p = subject.pid; return;`),
		"seat":                          rule(`var p = subject.seat; return;`),
		"method that is not listed":     rule(`subject.toString(); return;`),
		"the parameter under another name in a nested function": rule(`var f = function (x, subject) { return subject.isInGroup("g"); }; return;`),
		"store on polkit":                 rule(`polkit._s = subject;`),
		"store on polkit.log":             rule(`polkit.log = function (m) { return m; };`),
		"store a closure":                 rule(`polkit._f = function () { return subject.isInGroup("x"); };`),
		"store on the global":             rule(`globalThis.s = subject;`),
		"rule with the parameter bound":   `polkit.addRule(function (action, subject) { return subject.isInGroup; });`,
		"rule registered by name":         `function f(a, s) { return s.local; } polkit.addRule(f);`,
		"rule through an alias of polkit": `var p = polkit; p.addRule(function (a, s) { return s.isInGroup("x"); });`,
		"addRule overwritten":             `polkit.addRule = function (f) { return f; };`,
		"addRule by index":                `polkit["addRule"](function (a, s) { return s.local; });`,
		"eval":                            rule(`eval("subject");`),
		"Function":                        rule(`new Function("s", "return s");`),
	}
	for name, src := range cases {
		if v, r := ScanFileExtended("x.rules", []byte(src)); v != Undecided {
			t.Errorf("%s: %s", name, Describe(v, r))
		}
	}
}

// The plain uses it allows.
func TestExtendedPlainUses(t *testing.T) {
	cases := map[string]string{
		"properties":       rule(`var u = subject.user; var l = subject.local && subject.active; return;`),
		"comparison":       rule(`if (subject.user == "x" || subject.system_unit != "y" || subject.no_new_privileges === true) return;`),
		"as a spawn arg":   rule(`var r = polkit.spawn(["/x", subject.user, subject.local ? "t" : "f", action.id]); return;`),
		"in polkit.log":    rule(`polkit.log("u=" + subject.user + " a=" + action.id);`),
		"a spread of else": rule(`var a = [1]; var b = [...a]; return;`),
		"a property of another object named like it": rule(`var o = {}; return o.subject;`),
		"string method on a property":                rule(`return subject.user.indexOf("a") == 0 ? polkit.Result.NO : undefined;`),
	}
	for name, src := range cases {
		if v, r := ScanFileExtended("x.rules", []byte(src)); v != None {
			t.Errorf("%s: %s", name, Describe(v, r))
		}
	}
}

// State shared between files. The storing file is judged too, and is not
// None: the subject, or a function that reaches it, can't be stored without
// naming the parameter beyond its plain properties. So the whole set is
// Undecided, whatever the file that reads it looks like on its own.
func TestExtendedSharedState(t *testing.T) {
	dirs := DefaultDirs("")
	storeSubject := `polkit.addRule(function (action, subject) { polkit._s = subject; });`
	storeClosure := `polkit.addRule(function (action, subject) { polkit._f = function (g) { return subject.isInGroup(g); }; });`
	storeGlobal := `var saved; polkit.addRule(function (action, subject) { saved = subject; });`
	storeFunc := `var check; polkit.addRule(function (action, subject) { check = function (g) { return subject.isInGroup(g); }; });`
	storeViaProp := `polkit.addRule(function (action, subject) { polkit.x = {s: subject}; });`
	// readers: none of them names the parameter, and some have no banned word either
	readers := map[string]string{
		"polkit._s.isInGroup":     `polkit.addRule(function (a, b) { if (polkit._s.isInGroup("x")) return polkit.Result.YES; });`,
		"polkit._f(g)":            `polkit.addRule(function (a, b) { if (polkit._f("x")) return polkit.Result.YES; });`,
		"global through a string": `polkit.addRule(function (a, b) { var f = saved["is" + "InGroup"]; if (f("x")) return polkit.Result.YES; });`,
		"global function":         `polkit.addRule(function (a, b) { if (check("x")) return polkit.Result.YES; });`,
		"a negated read":          `polkit.addRule(function (a, b) { if (!saved["is" + "InGroup"]("x")) return polkit.Result.YES; });`,
	}
	stores := map[string]string{"subject on polkit": storeSubject, "closure on polkit": storeClosure,
		"subject in a global": storeGlobal, "closure in a global": storeFunc, "subject in an object": storeViaProp}
	for sn, store := range stores {
		if v, r := ScanFileExtended("a.rules", []byte(store)); v != Undecided {
			t.Errorf("the storing file %s: %s", sn, Describe(v, r))
		}
		for rn, read := range readers {
			// each in its own folder, in either order of names
			for _, names := range [][2]string{{"10-a.rules", "20-b.rules"}, {"20-a.rules", "10-b.rules"}} {
				m := newMem().put(etc, names[0], store).put(usr, names[1], read)
				if v, r := ScanRulesExtended(m, dirs); v != Undecided {
					t.Errorf("%s read by %s: %s", sn, rn, Describe(v, r))
				}
			}
		}
	}
	// A reader that is clean of banned words is None on its own (it names no
	// parameter): the set is Undecided because of the storing file alone.
	if v, _ := ScanFileExtended("b.rules", []byte(readers["global through a string"])); v != None {
		t.Errorf("the reader alone: %s", v)
	}
	// A file of the set is judged whatever its folder: the AND over all four.
	for _, d := range dirs {
		m := newMem().put(d, "30-store.rules", storeSubject)
		for _, other := range dirs {
			m.put(other, "10-"+itoa(len(other))+".rules", rule(`if (subject.isInGroup("g")) return polkit.Result.YES;`))
		}
		if v, r := ScanRulesExtended(m, dirs); v != Undecided {
			t.Errorf("store in %s: %s", d, Describe(v, r))
		}
	}
}

// The whole answer is the AND of every file in all four folders, in
// extended mode too.
func TestExtendedIsAnAndOverAllFolders(t *testing.T) {
	dirs := DefaultDirs("")
	good := rule(`var x = [1, 2]; if (x.indexOf(1) >= 0 && subject.local) return polkit.Result.YES;`) // None only in extended
	bad := rule(`var s = subject; return;`)
	absence := rule(`if (!subject.isInGroup("g")) return polkit.Result.YES;`)
	m := newMem()
	for i, d := range dirs {
		m.put(d, "1"+itoa(i)+"-good.rules", good)
	}
	if v, r := ScanRulesExtended(m, dirs); v != None {
		t.Errorf("all good: %s", Describe(v, r))
	}
	if v, _ := ScanRules(m, dirs); v != Undecided {
		t.Errorf("strict on the same: %s", v)
	}
	for _, d := range dirs {
		one := newMem()
		for i, d2 := range dirs {
			one.put(d2, "1"+itoa(i)+"-good.rules", good)
		}
		one.put(d, "99-bad.rules", bad)
		if v, r := ScanRulesExtended(one, dirs); v != Undecided {
			t.Errorf("one bad file in %s: %s", d, Describe(v, r))
		}
		one.put(d, "98-absence.rules", absence)
		if v, r := ScanRulesExtended(one, dirs); v != Found {
			t.Errorf("one absence grant in %s: %s", d, Describe(v, r))
		}
	}
}

// The three Fedora KDE files the strict whitelist can't read are None in
// extended mode.
func TestExtendedFedoraKDEFiles(t *testing.T) {
	for _, rel := range []string{
		"fedora-45/plasma-setup/plasma-setup-polkit.rules",
		"fedora-45/upower/org.freedesktop.upower.rules",
		"fedora-45/polkit-pkla-compat/49-polkit-pkla-compat.rules",
	} {
		b, err := os.ReadFile(filepath.Join("testdata", "stock", rel))
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := ScanFile(filepath.Base(rel), b); v != Undecided {
			t.Errorf("%s strict: %s", rel, v)
		}
		if v, r := ScanFileExtended(filepath.Base(rel), b); v != None || r != ReasonNoParams {
			t.Errorf("%s extended: %s", rel, Describe(v, r))
		}
	}
}
