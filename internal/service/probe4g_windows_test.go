//go:build windows

package service

// AGENT-PLAN §6 A3.10c, the fifth round's last part (5b-2), on variant
// y's flow (probe4f) with z's lists (round 5d; y's lists did not run):
// variants wa, wap and wb differ only in the program's restricted token.
// On z's lists the program can reach its launcher (item 17), so what a
// program does here may go through the launcher's token too:
//
//   - wb: today's: privileges removed, INTERACTIVE deny-only, no
//     restricting SID (the lead's option b);
//   - wa: the logon SID as the one restricting SID (option a);
//   - wap: the logon SID, Everyone, Users and RESTRICTED as restricting
//     SIDs (a, in the usual form, in case a alone cannot run anything).
//
// Each program then works in run folders the service made (item 15):
// work and tmp, in a root the program may only list, with the logon SID
// Modify inherit-only inside and no DELETE on the folders themselves. It
// tries to rename them away; runs git, node and python (tempfile.mkdtemp)
// with TMP in tmp; writes to HKCU without a hive (item 23: reg.exe and
// python's winreg, and git config --global's file); creates a folder and
// a key file with an explicit list, and the same by a plain create and a
// separate set (python 3.13's mkdir list, the key variants); and runs
// ssh-keygen -y and ssh -i on each key file. The launcher (the
// unrestricted logon-#2 token) makes the same explicit-list creates. The
// service then removes the root; if it can't, a short process as the
// runner in a job of its own removes it first (item 16).

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// p4LwPythonList is the list python 3.13 and later give mkdir(0o700) on
// Windows: SYSTEM, Administrators and the owner (OWNER RIGHTS).
const p4LwPythonList = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"

// p4LwRestricted makes the program's token for phase wa, wap or wb.
func p4LwRestricted(own windows.Token, phase, logon string) (windows.Token, error) {
	if p4LwIsWB(phase) {
		return restrictToken(own, "interactive")
	}
	sids := []string{logon}
	if phase == "wap" {
		sids = append(sids, "S-1-1-0", "S-1-5-32-545", "S-1-5-12")
	}
	var restrict []windows.SIDAndAttributes
	for _, s := range sids {
		sid, err := windows.StringToSid(s)
		if err != nil {
			return 0, err
		}
		restrict = append(restrict, windows.SIDAndAttributes{Sid: sid})
	}
	var r windows.Token
	if ok, _, e := procCreateRestrictedToken2.Call(uintptr(own), 0x1 /* DISABLE_MAX_PRIVILEGE */, 0, 0, 0, 0,
		uintptr(len(restrict)), uintptr(unsafe.Pointer(&restrict[0])), uintptr(unsafe.Pointer(&r))); ok == 0 {
		return 0, fmt.Errorf("CreateRestrictedToken: %w", e)
	}
	return r, nil
}

// p4LwIsW reports whether label is one of this part's variants.
func p4LwIsW(label string) bool {
	switch label {
	case "wa", "wap", "wb", "wbb", "wbc", "wbn", "wbl":
		return true
	}
	return false
}

// p4LwIsWB reports whether label is wb or one of its round-5e variants
// (the same program token: today's).
func p4LwIsWB(label string) bool {
	return label == "wb" || label == "wbb" || label == "wbc" || label == "wbn" || label == "wbl"
}

// p4LwOW is the OWNER RIGHTS entry the run folders pass on, for label.
func p4LwOW(label string) string {
	switch label {
	case "wbb":
		return "(A;CIIO;0x120000;;;OW)" // to subfolders only, not to files
	case "wbn":
		return "" // the control: none
	}
	return "(A;OICIIO;0x120000;;;OW)"
}

// p4LwCreates makes, in dir, a folder and a file each with an explicit
// list, and the same by a plain create and a separate set, and reads each
// list back. The file's content is key (a throwaway key) when given.
func p4LwCreates(dir, prefix string, key []byte, fileList string) map[string]string {
	out := map[string]string{}
	d1 := filepath.Join(dir, prefix+"-sd-dir")
	out["sd_create_dir"] = p4LxMakeDir(d1, p4LwPythonList)
	out["sd_create_dir_sddl"] = p4SDDL(d1)
	d2 := filepath.Join(dir, prefix+"-plain-dir")
	if err := os.Mkdir(d2, 0o700); err != nil {
		out["plain_then_set_dir"] = "mkdir: " + err.Error()
	} else {
		out["plain_then_set_dir"] = p4LwSetList(d2, p4LwPythonList)
	}
	out["plain_then_set_dir_sddl"] = p4SDDL(d2)
	content := key
	if content == nil {
		content = []byte("probe4\n")
	}
	f1 := filepath.Join(dir, prefix+"-sd-file")
	out["sd_create_file"] = p4LxWriteKeyBytes(content, f1, fileList)
	out["sd_create_file_sddl"] = p4SDDL(f1)
	f2 := filepath.Join(dir, prefix+"-plain-file")
	if err := os.WriteFile(f2, content, 0o600); err != nil {
		out["plain_then_set_file"] = "write: " + err.Error()
	} else {
		out["plain_then_set_file"] = p4LwSetList(f2, fileList)
	}
	out["plain_then_set_file_sddl"] = p4SDDL(f2)
	return out
}

// p4LwSetList sets path's list (protected) to the SDDL's.
func p4LwSetList(path, sddl string) string {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err.Error()
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err.Error()
	}
	return errString(windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}

// p4LwCmd is the program's work: the run folders and what to do in them.
type p4LwCmd struct {
	Root  string            `json:"root"`
	Work  string            `json:"work"`
	Tmp   string            `json:"tmp"`
	Paths map[string]string `json:"paths"`
	Key   string            `json:"key,omitempty"` // a key file the program may read
	Port  int               `json:"port,omitempty"`
	Label string            `json:"label"`
	// Ctl is a folder like work but without the OWNER RIGHTS entry: the
	// owner's implicit WRITE_DAC stands there (the control of the
	// plain-then-set creates).
	Ctl string `json:"ctl,omitempty"`
}

// p4LwProgDo is the program's part of a p4LwCmd.
func p4LwProgDo(c p4LwCmd) map[string]string {
	out := map[string]string{}
	// Item 15: the run folders can't be moved or removed by the run.
	for _, d := range []string{c.Work, c.Tmp} {
		n := filepath.Base(d)
		if err := os.Rename(d, d+"-moved"); err != nil {
			out["rename_"+n] = err.Error()
		} else {
			out["rename_"+n] = "ok (moved back: " + errString(os.Rename(d+"-moved", d)) + ")"
		}
		p, _ := windows.UTF16PtrFromString(d)
		if err := windows.RemoveDirectory(p); err != nil {
			out["remove_"+n] = err.Error()
		} else {
			out["remove_"+n] = "ok (made again: " + errString(os.Mkdir(d, 0o700)) + ")"
		}
	}
	// The tools, with TMP in tmp.
	tl := p4LxTools{Dir: c.Work, Tmp: c.Tmp, Paths: c.Paths, Key: c.Key, Port: c.Port, Reg: "VettidProbe-" + c.Label}
	// Round 5g: OpenSSH takes a key file only if its owner is the user
	// (or SYSTEM or Administrators) and its list names no one else. The
	// run writes each key itself, so its owner is the runner's user SID:
	// u grants that SID read, us adds SYSTEM, and c (the logon SID only)
	// is the baseline that failed in 5e. They go in tmp, where logon #1's
	// tries reach them.
	if c.Key != "" && c.Tmp != "" {
		tok := windows.GetCurrentProcessToken()
		user, lsid := readTokenFacts(tok).User, logonSIDOf(tok)
		for _, kv := range []p4LxKeyVar{
			{Name: "u", SDDL: "D:P(A;;FR;;;" + user + ")"},
			{Name: "us", SDDL: "D:P(A;;FR;;;" + user + ")(A;;FA;;;SY)"},
			{Name: "c", SDDL: "D:P(A;;FR;;;" + lsid + ")"},
		} {
			kv.Path = filepath.Join(c.Tmp, "key-"+kv.Name)
			tl.KeyVariants = append(tl.KeyVariants, kv)
		}
	}
	var key []byte
	if c.Key != "" {
		if bb, err := os.ReadFile(c.Key); err != nil {
			out["key_read"] = err.Error()
		} else {
			key = bb
			out["key_read"] = "ok"
		}
	}
	for k, v := range p4LxRunTools(tl) {
		out["tool_"+k] = v
	}
	// The creates, and the key files by both ways: the lists of key
	// variant c (the logon SID FR only) and of python's mkdir.
	logon := logonSIDOf(windows.GetCurrentProcessToken())
	for k, v := range p4LwCreates(c.Work, "run", key, "D:P(A;;FR;;;"+logon+")") {
		out["create_"+k] = v
	}
	if c.Ctl != "" {
		for k, v := range p4LwCreates(c.Ctl, "ctl", nil, "D:P(A;;FR;;;"+logon+")") {
			out["control_no_ow_"+k] = v
		}
	}
	if key != nil {
		for _, kind := range []string{"sd", "plain"} {
			f := filepath.Join(c.Work, "run-"+kind+"-file")
			if p := c.Paths["ssh-keygen"]; p != "" {
				out["key_"+kind+"_keygen_y"] = p4LxTool(c.Work, nil, p, "-y", "-f", f)
			}
		}
		clear(key)
	}
	return out
}

// runP4LxClean is a short process as the runner: it empties each folder
// in the folder named by -p4-files (the run root's work and tmp, which it
// may not remove themselves) and records the result in -p4-out.
func runP4LxClean() int {
	res := map[string]string{"user": readTokenFacts(windows.GetCurrentProcessToken()).User, "logon_sid": logonSIDOf(windows.GetCurrentProcessToken())}
	dirs, err := os.ReadDir(*p4Files)
	if err != nil {
		res["list"] = err.Error()
	}
	for _, d := range dirs {
		sub := filepath.Join(*p4Files, d.Name())
		entries, err := os.ReadDir(sub)
		if err != nil {
			res[d.Name()] = "list: " + err.Error()
			continue
		}
		var errs []string
		for _, en := range entries {
			if err := os.RemoveAll(filepath.Join(sub, en.Name())); err != nil {
				errs = append(errs, err.Error())
			}
		}
		res[d.Name()] = fmt.Sprintf("%d entries, %d not removed %v", len(entries), len(errs), errs)
	}
	_ = writeJSON(*p4Out, res)
	return 0
}

// p4LwWork is the service's part: it makes the run folders for the
// program's logon SID, writes a key file the program may read, sends the
// work, then removes the root (with the runner's own cleanup if needed).
func p4LwWork(e p4LxSvcEnv, y *p4LyY, runDir, progOut string, tok windows.Token) map[string]string {
	res := map[string]string{}
	logon := y.LogonSID
	root := filepath.Join(e.cmdDir, p4LxFolder(y.Label+"root", e.c.Tag))
	res["root"] = p4LxMakeDir(root, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+e.svcSID+")(A;;0x1200a9;;;"+logon+")")
	if res["root"] != "ok" {
		return res
	}
	e.folder(root)
	// No DELETE for the logon SID on work and tmp themselves (0x1200af:
	// list, add file, add folder, read, traverse); Modify inside.
	runList := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + e.svcSID + ")(A;;0x1200af;;;" + logon + ")(A;OICIIO;0x1301bf;;;" + logon + ")" + p4LwOW(y.Label)
	if y.Label == "wbl" {
		// Round 5f: OWNER RIGHTS takes the owner's implicit WRITE_DAC from
		// every logon of the runner; this gives it back, explicitly, to this
		// run's logon SID only.
		runList += "(A;OICIIO;WD;;;" + logon + ")"
	}
	work, tmp := filepath.Join(root, "work"), filepath.Join(root, "tmp")
	res["work"], res["tmp"] = p4LxMakeDir(work, runList), p4LxMakeDir(tmp, runList)
	res["work_sddl"], res["tmp_sddl"] = p4SDDL(work), p4SDDL(tmp)
	ctl := filepath.Join(root, "ctl")
	res["ctl"] = p4LxMakeDir(ctl, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+e.svcSID+")(A;;0x1200af;;;"+logon+")(A;OICIIO;0x1301bf;;;"+logon+")")
	key := ""
	if e.c.SSHKey != "" {
		key = filepath.Join(runDir, "id_given")
		res["key_given"] = p4LxWriteKey(e.c.SSHKey, key, "D:P(A;;FA;;;"+e.svcSID+")(A;;FA;;;SY)(A;;FR;;;"+logon+")")
	}
	p4LwWriteCmd(runDir, y.Label, p4LxCmd{Seq: 3, Stage: "work", W: &p4LwCmd{Root: root, Work: work, Tmp: tmp, Ctl: ctl, Paths: e.c.Tools, Key: key, Port: e.c.SSHPort, Label: y.Label}})
	if p, ok := p4LxWait(progOut, 12*time.Minute, func(p p4LxProg) bool { return p.Ack >= 3 }); ok {
		y.Program = p
		res["ack"] = "ok"
	} else {
		res["ack"] = "no ack"
	}
	// Round 5e: what logon #1 (an earlier logon of the same runner) can do
	// to each file and folder the run made, by full path.
	if runFiles := p4LwRunFiles(work, tmp); len(runFiles) > 0 {
		res["logon1_run_files"] = fmt.Sprintf("%d tried: %s", len(runFiles), e.stage(p4LxCmd{Stage: y.Label + "-runfiles", Files: runFiles, FileByName: true, FileRoot: root + string(filepath.Separator)}))
	} else {
		res["logon1_run_files"] = "none found"
	}
	// Item 16: the service removes the root; if it can't, the runner does.
	if err := os.RemoveAll(root); err == nil {
		res["service_remove"] = "ok"
		return res
	} else {
		res["service_remove"] = err.Error()
	}
	res["runner_clean"] = p4LwRunnerClean(e, root, runDir, tok)
	res["service_remove_after"] = errString(os.RemoveAll(root))
	return res
}

// p4LwWriteCmd writes a w program's command into its run folder (a w
// program's token may not reach the shared command folder).
func p4LwWriteCmd(runDir, label string, c p4LxCmd) {
	_ = writeJSON(filepath.Join(runDir, "launcherx-cmd-"+label+".txt"), c)
}

// p4LwRunnerClean runs a short process as the runner, with the run's own
// token (so its logon SID, which the folders grant) in a job of its own,
// that empties the run root's folders, and returns its record.
func p4LwRunnerClean(e p4LxSvcEnv, root, runDir string, tok windows.Token) string {
	out := filepath.Join(runDir, "clean-"+randHex(4)+".json")
	cl, _ := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" -test.run=^TestProbe4ChildHelper$ -p4-mode=launcherx-clean -p4-out="%s" -p4-files="%s"`, e.c.Exe, out, root))
	dir, _ := windows.UTF16PtrFromString(filepath.Dir(e.c.Exe))
	dsk, _ := windows.UTF16PtrFromString(e.desk)
	si := &windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: dsk}
	envBlock := p4LzEnvBlock(runDir)
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cl, nil, nil, false,
		windows.CREATE_SUSPENDED|windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, &envBlock[0], dir, si, &pi); err != nil {
		return "CreateProcessAsUser: " + err.Error()
	}
	job, err := killOnCloseJob()
	if err == nil {
		err = windows.AssignProcessToJobObject(job, pi.Process)
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(pi.Thread)
		return "job: " + err.Error()
	}
	_, _ = windows.ResumeThread(pi.Thread)
	ev, _ := windows.WaitForSingleObject(pi.Process, 60000)
	windows.CloseHandle(job) // ends it if it still runs
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	bb, err := os.ReadFile(out)
	if err != nil {
		return fmt.Sprintf("no record (wait %#x): %v", ev, err)
	}
	_ = os.Remove(out)
	return strings.TrimSpace(string(bb))
}

// p4LwFacts logs a w variant's work, after p4LyFacts has logged the rest.
func p4LwFacts(t *testing.T, y *p4LyY, pr p4LxProber) {
	if y == nil {
		return
	}
	n := "launcher " + y.Label
	today := "today's: INTERACTIVE deny-only, no restricting SID"
	kind := map[string]string{"wa": "the logon SID as the restricting SID", "wap": "logon SID, Everyone, Users and RESTRICTED as restricting SIDs",
		"wb": today, "wbb": today, "wbc": today + "; default owner the logon SID", "wbn": today,
		"wbl": today + "; WRITE_DAC inherit-only for the run's logon SID"}[y.Label]
	l := y.Launcher
	ow := p4LwOW(y.Label)
	if ow == "" {
		ow = "none (the control)"
	}
	p4Fact(t, n+" token", "kind", kind, "lists", "z's (the program can reach its launcher, item 17)", "program_start", l.ProgStart,
		"program_ran", strconv.FormatBool(y.Program.LogonSID != ""), "program_exit_if_no_record", y.ProgExit,
		"program_default_owner", l.ProgOwner, "program_acks", strconv.Itoa(y.Program.Ack), "run_folders_owner_rights", ow)
	p4Fact(t, n+" launcher_creates", "who", "the launcher (logon #2, unrestricted)", "results", p4LyMap(l.Creates))
	p4Fact(t, n+" service_work", "results", p4LyMap(y.Work))
	w := y.Program.W
	var keys []string
	for k := range w {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p4Fact(t, n+" work", "item", k, "result", w[k])
	}
	keys = keys[:0]
	prefix := y.Label + "-runfiles/"
	for k := range pr.Files {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := pr.Files[k]
		p4Fact(t, n+" logon1_run_file", "file", strings.TrimPrefix(k, prefix), "read", f.Read, "write_dac_read_control", f.WriteDACRead,
			"rewrite", f.Rewrite, "read_after", f.ReadAfter, "who", "logon #1 (an earlier logon of the same runner), by full path")
	}
	// wb and its variants run today's token: their programs must run. wa's
	// may not (round 5d); its exit code is the fact.
	if p4LwIsWB(y.Label) && y.Create == "ok" {
		if y.Program.LogonSID == "" {
			t.Errorf("variant %s: the program did not run (%s)", y.Label, y.ProgExit)
		} else if y.Work["root"] != "ok" {
			t.Errorf("variant %s: the run root: %q", y.Label, y.Work["root"])
		}
	}
}

// p4LwRunFiles lists what the run made under work and tmp (three levels,
// at most 40 entries), for logon #1's tries.
func p4LwRunFiles(dirs ...string) []string {
	var out []string
	var walk func(d string, depth int)
	walk = func(d string, depth int) {
		entries, err := os.ReadDir(d)
		if err != nil {
			return
		}
		for _, en := range entries {
			if len(out) >= 40 {
				return
			}
			p := filepath.Join(d, en.Name())
			out = append(out, p)
			if en.IsDir() && depth < 3 {
				walk(p, depth+1)
			}
		}
	}
	for _, d := range dirs {
		walk(d, 1)
	}
	return out
}
