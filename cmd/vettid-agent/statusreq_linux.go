//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/share"
)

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
		if name == "other" {
			fmt.Fprintf(stdout, "The policy check could not remove an entry of %s, or move it to %s/quarantine, so its result stays not checked and each pass waits a minute before it ends. Look at the folder with `ls -la %s` and remove the entry as root; if that is refused, run `chattr -R -i -a` on it first.\n", req, install.PolicyCheckDir, shellQuote(req))
			continue
		}
		p := shellQuote(req + "/" + name)
		fmt.Fprintf(stdout, "The policy check could not remove the entry %s of %s, or move it to %s/quarantine, so its result stays not checked and each pass waits a minute before it ends. Remove it as root: `rm -rf %s`; if that is refused, run `chattr -R -i -a %s` first.\n", name, req, install.PolicyCheckDir, p, p)
	}
	return code
}
