//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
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
	// Pairing n's own requests folder, walked as a pass walks it: a level the
	// walk refuses makes each pass of that pairing wait (its results have no
	// request to carry a code), so it is looked at here.
	code := statusReqRefusal(stdout, "Pairing "+n+"'s requests folder", pairingChain(n), n, "")
	if statusPolicyParts(n, stdout) > code {
		code = 1
	}
	return code
}

// statusReqOwner is the account the folders of the chain belong to (root's);
// tests replace it.
var statusReqOwner uint32

// statusChain is a chain the status walks as a pass does, under the host's
// root.
func statusChain(rel ...string) checker.Chain {
	start := statusWatchHost.Root
	if start == "" {
		start = "/"
	}
	return checker.Chain{Start: start, Rel: rel, Owner: statusReqOwner}
}

func pairingChain(n string) checker.Chain { return statusChain("run", "vettid-checker", n) }

// statusPolicyParts is statusPolicyReq's look at the policy check's part.
func statusPolicyParts(n string, stdout io.Writer) int {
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
	// The policy check's folder as the walk sees it now: a level it refuses
	// is what the codes are about, whichever code the last pass wrote, and
	// `rm -rf` on an entry beneath a level that is a link would reach the
	// target's.
	refusedNow := checker.ProbeReq(policyStatusChain()).Unopenable()
	if refusedNow {
		code = statusReqRefusal(stdout, "The policy check's requests folder", policyStatusChain(), n, install.PolicyCheckServiceUnit)
	} else if slices.Contains(a.Policy.NotChecked, checker.CodeReqUnopenable) {
		fmt.Fprintf(stdout, "The policy check's requests folder %s was refused at the last check and is accepted again, so a new check is due; the result stays not checked until it has run. To check now run `systemctl start %s`.\n", req, install.PolicyCheckServiceUnit)
		code = 1
	}
	for _, c := range a.Policy.NotChecked {
		name, ok := strings.CutPrefix(c, checker.CodeReqStuck+":")
		if !ok || refusedNow {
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

func policyStatusChain() checker.Chain { return statusChain("run", "vettid-policycheck") }

// statusReqRefusal says what refuses the walk to the requests folder of chain
// ch (policy check or pairing n), if anything does, and the fix: the exact
// level that was refused, with no slash at its end, and for each cause what is
// safe to run (measured on Debian 13, systemd 257, and Ubuntu 26.04, systemd
// 259: `systemd-tmpfiles --create` on the install's own file repairs a wrong
// owner and a wrong mode, of the folder and of the one above it, and leaves a
// link or a file where a folder belongs as it is, with exit status 0).
//   - a link, or a file in place of a folder: only that entry is removed,
//     with `rm` and never `rm -r`, which would go through the link; the
//     folders are then made again by `systemd-tmpfiles --create`;
//   - another owner or a mode open to others: `systemd-tmpfiles --create` on
//     the file that makes the folder;
//   - /run or /: no command at all, only what was refused;
//   - a folder that can't be opened or listed for another reason: what to
//     look at.
//
// A path that is not plain text gets no command. The wording is chosen; not in
// the spec. unit, if not empty, is the service that starts a check now. It
// returns 1 if a level is refused, else 0; a folder that is not there is not
// refused (no pass is started from it).
func statusReqRefusal(stdout io.Writer, what string, ch checker.Chain, n, unit string) int {
	r := checker.ProbeReq(ch)
	if !r.Unopenable() {
		return 0
	}
	stdout = share.DisplayWriter(stdout)
	level := strings.TrimPrefix(r.Path, statusWatchHost.Root)
	if level == "" {
		level = "/"
	}
	// A pairing's pass answers no request from a refused folder, so it writes
	// no result; the policy check writes its parts not checked.
	effect := "the result stays not checked"
	if unit == "" {
		effect = "no request is answered"
	}
	fmt.Fprintf(stdout, "%s %s is refused at %s: %s, so %s and each pass waits a minute before it ends. %s\n",
		what, statusReqPath(ch), level, r.Reason(), effect, statusRefusalFix(r.Kind, level, n, unit))
	return 1
}

// statusReqPath is the requests folder of ch as the administrator knows it,
// with no slash at its end.
func statusReqPath(ch checker.Chain) string {
	return "/" + strings.Join(append(append([]string(nil), ch.Rel...), checker.ReqName), "/")
}

// statusTmpfiles is the tmpfiles.d file that makes the folder at level, or
// "" for a level that no file of ours makes (/run, /).
func statusTmpfiles(level, n string) string {
	switch level {
	case install.PolicyCheckDir, install.PolicyCheckDir + "/" + checker.ReqName:
		return install.PolicyCheckTmpfiles
	case checker.BaseDir:
		return install.CheckerSharedTmpfiles
	case checker.Dir(n), checker.Dir(n) + "/" + checker.ReqName:
		return install.CheckerTmpfiles(n)
	}
	return ""
}

// plainPath says whether p is text a command can carry: only letters,
// digits and . _ - / .
func plainPath(p string) bool {
	for _, c := range []byte(p) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '/') {
			return false
		}
	}
	return p != ""
}

// statusRefusalFix is the fix for one cause at level (see statusReqRefusal).
func statusRefusalFix(kind checker.RefusalKind, level, n, unit string) string {
	look := "Look at it with `ls -ld " + shellQuote(level) + "`, `lsattr -d " + shellQuote(level) + "` and the mounts with `findmnt -T " + shellQuote(level) + "`."
	if !plainPath(level) {
		return "Look at the folder with `ls -la` on its parent; no command is named for a path that is not plain text."
	}
	file := statusTmpfiles(level, n)
	var tmpfiles string
	if file != "" {
		tmpfiles = shellQuote(install.TmpfilesDir + "/" + file)
	}
	var fix string
	switch kind {
	case checker.RefusedLink, checker.RefusedNotDir:
		if tmpfiles == "" {
			return look
		}
		// `systemd-tmpfiles --create` alone leaves such an entry as it is; and
		// `rm -r` on a link would remove what it leads to.
		fix = "Remove only that entry with `rm " + shellQuote(level) + "` (never `rm -r` or `rm -rf`), then make the folders again with `systemd-tmpfiles --create " + tmpfiles + "`; `systemd-tmpfiles --create` alone leaves it as it is."
	case checker.RefusedOwner, checker.RefusedMode:
		if tmpfiles == "" {
			return look
		}
		fix = "Repair it with `systemd-tmpfiles --create " + tmpfiles + "`."
	default:
		return look
	}
	if unit != "" {
		fix += " The pass that is waiting writes a request once the folder is accepted again; to check now run `systemctl start " + unit + "`."
	} else {
		fix += " A helper's next request starts a check."
	}
	return fix
}
