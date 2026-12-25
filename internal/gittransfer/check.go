// Package gittransfer holds the connector's side of a git transfer: a
// fetch or a push the service runs in a repository of its own, the
// commits passed in and out as one bundle (AGENT-PLAN §4.9 "Git
// transfers", VAULT-MESSAGING §10.11 "Git transfers"). This file holds
// the form checks the connector applies before anything is sent: the
// URL's canonical form, branch names and commit ids. The vault applies
// the same rules; both test every row of the spec's tables.
package gittransfer

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrForm wraps every refusal of a URL, a branch or an id; the message
// names the rule, for the agent (AGENT-PLAN §4.9: bad_request, with the
// rule).
var ErrForm = errors.New("git transfer: not in the required form")

func formErr(what, rule string) error {
	return fmt.Errorf("%w: %s: %s", ErrForm, what, rule)
}

const (
	maxURL     = 512
	maxHost    = 253
	maxLabel   = 63
	maxSegment = 255
	maxBranch  = 200
)

// CheckURL reports whether u is in the canonical form: "https://", a
// lowercase DNS name whose last label starts with a letter, an optional
// port other than 443, and a path of one or more plain segments, at most
// 512 bytes in all. It returns the host, which the member is shown on
// its own.
func CheckURL(u string) (host string, err error) {
	if len(u) > maxURL {
		return "", formErr("url", "at most 512 bytes")
	}
	const scheme = "https://"
	if !strings.HasPrefix(u, scheme) {
		return "", formErr("url", `must start with lowercase "https://"`)
	}
	rest := u[len(scheme):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return "", formErr("url", "needs a path")
	}
	authority, path := rest[:slash], rest[slash:]
	if strings.ContainsAny(authority, "@") {
		return "", formErr("url", "no user name or password")
	}
	host = authority
	if i := strings.IndexByte(authority, ':'); i >= 0 {
		host = authority[:i]
		if err := checkPort(authority[i+1:]); err != nil {
			return "", err
		}
	}
	if err := checkHost(host); err != nil {
		return "", err
	}
	if err := checkPath(path); err != nil {
		return "", err
	}
	return host, nil
}

func checkPort(p string) error {
	if p == "" {
		return formErr("url", "an empty port")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return formErr("url", "the port is decimal digits")
		}
	}
	if p[0] == '0' {
		return formErr("url", "the port has no leading zero and is not 0")
	}
	n, err := strconv.Atoi(p)
	if err != nil || n > 65535 {
		return formErr("url", "the port is 1 to 65535")
	}
	if n == 443 {
		return formErr("url", "no port 443 (the default)")
	}
	return nil
}

func checkHost(h string) error {
	if h == "" {
		return formErr("url", "an empty host")
	}
	if len(h) > maxHost {
		return formErr("url", "the host is at most 253 bytes")
	}
	if h[len(h)-1] == '.' {
		return formErr("url", "no final dot in the host")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" {
			return formErr("url", "an empty label in the host")
		}
		if len(l) > maxLabel {
			return formErr("url", "a host label is at most 63 bytes")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return formErr("url", "the host is lowercase a-z, 0-9, - and dots (an IP address is refused)")
			}
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return formErr("url", "a host label does not start or end with -")
		}
	}
	last := labels[len(labels)-1]
	if last[0] < 'a' || last[0] > 'z' {
		return formErr("url", "the host's last label starts with a letter (an IP address is refused)")
	}
	return nil
}

func checkPath(p string) error {
	// p starts with "/".
	if strings.ContainsAny(p, "%") {
		return formErr("url", "no %")
	}
	if strings.ContainsAny(p, "?#") {
		return formErr("url", "no query or fragment")
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" {
			return formErr("url", "no empty path segment and no trailing /")
		}
		if len(seg) > maxSegment {
			return formErr("url", "a path segment is at most 255 bytes")
		}
		if seg == "." || seg == ".." {
			return formErr("url", "no . or .. segment")
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '~' || c == '-') {
				return formErr("url", "a path segment is A-Z, a-z, 0-9, . _ ~ -")
			}
		}
	}
	return nil
}

// CheckBranch reports whether b is a branch name: 1-200 bytes of A-Z a-z
// 0-9 . _ / -, not starting with - or /, not ending with /, with no //
// and no .., and no segment that starts with . or ends with . or .lock.
// Patterns are the vault's (a pin's); a request names one branch.
func CheckBranch(b string) error {
	if b == "" || len(b) > maxBranch {
		return formErr("branch", "1 to 200 bytes")
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '/' || c == '-') {
			return formErr("branch", "A-Z, a-z, 0-9, . _ / -")
		}
	}
	if b[0] == '-' || b[0] == '/' {
		return formErr("branch", "does not start with - or /")
	}
	if strings.Contains(b, "..") {
		return formErr("branch", "no ..")
	}
	// A trailing / or a // shows as an empty segment.
	for _, seg := range strings.Split(b, "/") {
		switch {
		case seg == "":
			return formErr("branch", "no // and no trailing /")
		case seg[0] == '.':
			return formErr("branch", "no segment starts with .")
		case seg[len(seg)-1] == '.' || strings.HasSuffix(seg, ".lock"):
			return formErr("branch", "no segment ends with . or .lock")
		}
	}
	return nil
}

// CheckID reports whether id is a commit id as git writes it: 40 (SHA-1)
// or 64 (SHA-256) lowercase hex digits.
func CheckID(id string) error {
	if len(id) != 40 && len(id) != 64 {
		return formErr("id", "40 or 64 lowercase hex digits")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return formErr("id", "40 or 64 lowercase hex digits")
		}
	}
	return nil
}
