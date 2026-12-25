package gittransfer

import (
	"errors"
	"strings"
	"testing"
)

// TestCheckURLTable: every row of VAULT-MESSAGING §10.11 "Git transfers",
// the URL table, in its order.
func TestCheckURLTable(t *testing.T) {
	seg255 := strings.Repeat("a", 255)
	// A valid URL of exactly 512 bytes: "https://h.example/" (18 bytes),
	// then segments of 255 and 238 bytes joined by "/".
	long512 := "https://h.example/" + seg255 + "/" + strings.Repeat("b", 512-18-255-1)
	if len(long512) != 512 {
		t.Fatalf("the 512-byte vector is %d bytes", len(long512))
	}
	for _, c := range []struct {
		url  string
		ok   bool
		host string
	}{
		{"https://github.com/acme/site.git", true, "github.com"},
		{"https://git.example.com:8443/team/site", true, "git.example.com"},
		{"https://xn--bcher-kva.example/r", true, "xn--bcher-kva.example"},
		{"https://GitHub.com/acme/site.git", false, ""},
		{"HTTPS://github.com/acme/site.git", false, ""},
		{"https://github.com:443/acme/site.git", false, ""},
		{"https://github.com:0443/acme/site.git", false, ""},
		{"https://github.com/acme/site.git/", false, ""},
		{"https://github.com/acme//site.git", false, ""},
		{"https://github.com/acme/../site.git", false, ""},
		{"https://user@github.com/acme/site.git", false, ""},
		{"https://github.com/acme/site%2Egit", false, ""},
		{"https://github.com/acme/site.git?x=1", false, ""},
		{"https://192.0.2.7/r", false, ""},
		{"https://127.1/r", false, ""},
		{"https://2130706433/r", false, ""},
		{"https://0x7f.0.0.1/r", false, ""},
		{"https://[::1]/r", false, ""},
		{"https://github.com./acme/site.git", false, ""},
		{"http://github.com/acme/site.git", false, ""},
		{"git@github.com:acme/site.git", false, ""},
		{"https://github.com", false, ""},
		{"https://h.example:1/r", true, "h.example"},
		{"https://h.example:65535/r", true, "h.example"},
		{"https://h.example:0/r", false, ""},
		{"https://h.example:65536/r", false, ""},
		{"https://h.example/" + seg255, true, "h.example"},
		{"https://h.example/" + seg255 + "a", false, ""},
		{long512, true, "h.example"},
		{long512 + "b", false, ""},
	} {
		host, err := CheckURL(c.url)
		if c.ok != (err == nil) {
			t.Errorf("CheckURL(%.60q): %v; want valid %v", c.url, err, c.ok)
			continue
		}
		if err != nil && !errors.Is(err, ErrForm) {
			t.Errorf("CheckURL(%.60q): %v does not wrap ErrForm", c.url, err)
		}
		if host != c.host {
			t.Errorf("CheckURL(%.60q): host %q, want %q", c.url, host, c.host)
		}
	}
}

// TestCheckURLMore: the rules the table states but has no row for.
func TestCheckURLMore(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	// A host of exactly 253 bytes: four labels of 63 and one of "x".
	host253 := label63 + "." + label63 + "." + label63 + "." + label63[:59] + ".x"
	// A host of 254 bytes whose labels are each valid: only its length
	// refuses it.
	host254 := "a." + label63 + "." + label63 + "." + label63 + "." + label63[:58] + ".x"
	if len(host253) != 253 || len(host254) != 254 {
		t.Fatalf("the hosts are %d and %d bytes", len(host253), len(host254))
	}
	for _, c := range []struct {
		url string
		ok  bool
	}{
		{"https://" + label63 + ".example/r", true},
		{"https://" + label63 + "a.example/r", false},
		{"https://" + host253 + "/r", true},
		{"https://" + host254 + "/r", false},
		{"https://-a.example/r", false},
		{"https://a-.example/r", false},
		{"https://a..example/r", false},
		{"https://a_b.example/r", false},
		{"https://example/r", true},
		{"https://h.example:/r", false},
		{"https://h.example:8x/r", false},
		{"https://h.example/a/./b", false},
		{"https://h.example/a#f", false},
		{"https://h.example/a b", false},
		{"https://h.example/a~b_c-d.e", true},
		{"https://h.example/a+b", false},
		{"https://h.example/a/b+", false},
		{"https://u:p@h.example/r", false},
		{"https://h.example/", false},
		{"", false},
	} {
		if _, err := CheckURL(c.url); c.ok != (err == nil) {
			t.Errorf("CheckURL(%.60q): %v; want valid %v", c.url, err, c.ok)
		}
	}
}

// TestCheckBranchVectors: the branch vectors of VAULT-MESSAGING §10.11
// "Git transfers", and the limits.
func TestCheckBranchVectors(t *testing.T) {
	for _, b := range []string{"main", "agent/fix-1", "release/2.0", strings.Repeat("a", 200), "a_b/C.d-e"} {
		if err := CheckBranch(b); err != nil {
			t.Errorf("CheckBranch(%.40q): %v; want valid", b, err)
		}
	}
	for _, b := range []string{"-x", ".x", "a/.b", "a.", "a.lock", "a.lock/b", "a//b", "a..b", "a/",
		strings.Repeat("a", 201), "", "/a", "a b", "a*", "*", "agent/*", "a~b", "a^b", "a:b", "a\\b", "a@{b"} {
		if err := CheckBranch(b); err == nil || !errors.Is(err, ErrForm) {
			t.Errorf("CheckBranch(%.40q): %v; want a refusal", b, err)
		}
	}
}

func TestCheckID(t *testing.T) {
	for _, c := range []struct {
		id string
		ok bool
	}{
		{strings.Repeat("a", 40), true},
		{strings.Repeat("0", 64), true},
		{strings.Repeat("a", 39), false},
		{strings.Repeat("a", 41), false},
		{strings.Repeat("A", 40), false},
		{strings.Repeat("g", 40), false},
		{"-" + strings.Repeat("a", 39), false},
		{"", false},
	} {
		if err := CheckID(c.id); c.ok != (err == nil) {
			t.Errorf("CheckID(%q): %v; want valid %v", c.id, err, c.ok)
		}
	}
}

// TestCheckEveryByte: each of the 256 byte values in a host label, a
// port, a path segment and a branch is accepted exactly when the spec's
// set holds it.
func TestCheckEveryByte(t *testing.T) {
	in := func(set string, c byte) bool { return strings.IndexByte(set, c) >= 0 }
	const lower, upper, digit = "abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789"
	for i := 0; i < 256; i++ {
		c := byte(i)
		x := string([]byte{c})
		for _, k := range []struct {
			what, url string
			ok        bool
		}{
			// A / ends the host: https://a/a.example/r is the host a.
			{"host", "https://a" + x + "a.example/r", in(lower+digit+"-./", c)},
			{"port", "https://h.example:8" + x + "/r", in(digit, c)},
			{"path", "https://h.example/a" + x + "a", in(lower+upper+digit+"._~-", c) || c == '/'},
		} {
			if _, err := CheckURL(k.url); (err == nil) != k.ok {
				t.Errorf("%s with byte %#02x: %v; want valid %v", k.what, c, err, k.ok)
			}
		}
		if err := CheckBranch("a" + x + "a"); (err == nil) != (in(lower+upper+digit+"._-/", c)) {
			t.Errorf("branch with byte %#02x: %v", c, err)
		}
	}
}
