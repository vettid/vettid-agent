//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/share"
)

// statusLstat looks at an entry of the requests folder; a test replaces it to
// make the look fail.
var statusLstat = os.Lstat

// statusPolicyReq is the elevated status's look at the last policy check's
// part of pairing n (AGENT-LINUX-CHECKER §3.5, §3.6): each entry of the
// requests folder that the pass could neither remove nor move to quarantine
// (the part's not-checked code req_stuck:<name>) is named, with the folder
// and the fix. Exit status 1 when one is named. The wording is chosen; not in
// the spec. From an account that is not root's, or where admin.json is not
// there or can't be read, nothing is said: the file is the pass's, and an
// unreadable one is the run helper's concern, not this line's.
func statusPolicyReq(n string, stdout io.Writer) int {
	if !statusWatchElevated() {
		return 0
	}
	f, err := os.Open(statusWatchHost.Root + channel.ConfigDir(n) + "/" + checker.AdminName)
	if err != nil {
		return 0
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, checker.MaxAdmin+1))
	if err != nil {
		return 0
	}
	a, err := checker.ParseAdmin(b)
	if err != nil {
		return 0
	}
	stdout = share.DisplayWriter(stdout)
	code := 0
	req := install.PolicyCheckDir + "/req"
	for _, c := range a.Policy.NotChecked {
		name, ok := strings.CutPrefix(c, checker.CodeReqStuck+":")
		if !ok {
			continue
		}
		code = 1
		if !checker.ValidID(name) { // "other", or a code that no pass wrote: no name is put in a command
			fmt.Fprintf(stdout, "The policy check could not remove an entry of %s, or move it to %s/quarantine, so its result stays not checked and each pass waits a minute before it ends; a check asked for meanwhile can wait up to that minute. Look at the folder with `ls -la %s` and remove the entry as root; if that is refused, run `chattr -R -i -a` on it first. %s\n", req, install.PolicyCheckDir, shellQuote(req), statusReqAdvice(req, ""))
			continue
		}
		p := shellQuote(req + "/" + name)
		// The entry was removed after the pass last ended: the pass that
		// waited for that has written a request, so a new check is due.
		if _, err := statusLstat(statusWatchHost.Root + req + "/" + name); errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(stdout, "The entry %s of %s, which the policy check could not remove, is gone now, so a new check is due; the result stays not checked until it has run.\n", name, req)
			continue
		}
		fmt.Fprintf(stdout, "The policy check could not remove the entry %s of %s, or move it to %s/quarantine, so its result stays not checked and each pass waits a minute before it ends; a check asked for meanwhile can wait up to that minute. Remove it as root: `rm -rf %s`; if that is refused, run `chattr -R -i -a %s` first. %s\n", name, req, install.PolicyCheckDir, p, p, statusReqAdvice(req, req+"/"+name))
	}
	return code
}

// statusReqAdvice is the line for when removal is still refused after
// `chattr`: the attribute may be on the folder itself, /run may be read only,
// or the entry may be a mount point, and none of that is the entry's. The
// mounts are looked at with `findmnt -T` on the entry's own path, which names
// the mount that holds the entry; for an entry with no known name, on the
// entry the reader found with `ls -la`.
func statusReqAdvice(req, entry string) string {
	q := shellQuote(req)
	if entry == "" {
		return fmt.Sprintf("If removal is still refused, look at `lsattr -d %s` and, for the entry you found with `ls -la`, at the mounts with `findmnt -T` on its path.", q)
	}
	return fmt.Sprintf("If removal is still refused, look at `lsattr -d %s` and at the mounts with `findmnt -T %s`.", q, shellQuote(entry))
}
