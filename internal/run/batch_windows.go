//go:build windows

package run

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// A Windows batch file (.cmd or .bat) runs through System32's cmd.exe
// (AGENT-PLAN §4.9; owner decision b, GC #14880): cmd.exe /d /e:on /v:off /s /c
// with the batch file and each argument in double quotes. cmd.exe reads
// the command line again, and the batch file may read an argument again
// (%~1 strips our quotes; %* puts the arguments on a line it parses), so
// anything cmd.exe would take for a command is refused before anything
// starts, fail closed:
//   - % expands inside quotes too;
//   - & | < > run another command or redirect once %~1 strips the quotes;
//   - ( and ) end a parenthesized block early;
//   - ^ is an escape that %~1 drops, which changes the argument;
//   - ! expands where the batch turns on delayed expansion;
//   - " can't be escaped inside cmd.exe's quotes;
//   - C0 controls and DEL (a line break ends cmd.exe's line);
//   - any character outside ASCII: a program the batch starts may convert
//     it to its code page with a best-fit mapping that turns lookalikes
//     (U+FF02, the yen sign) into " or \ ;
//   - an argument that ends in a backslash: a program that reads its
//     command line by the C runtime's rules takes \" for a quote, so the
//     argument would run into the next.
//
// The batch file's path and the working folder (the path is on the
// command line; cmd.exe reads the folder for %cd%) follow the same rule
// for ASCII, but a character outside ASCII is refused only if this
// system's ANSI code page, read at each run, turns it into one of the
// refused characters, a backslash or a control character, DBCS second
// bytes included (owner decision b, GC #15715; batchPathText). cmd.exe
// itself keeps such a path as it is; the risk is a program the batch
// starts that reads its command line in the ANSI code page, and an
// account name such as José must not keep every npm tool from running. A
// character that has no mapping becomes ? there, which is no command.
// The member's account folders the run is given (USERPROFILE, APPDATA,
// ...; copiedNames) get the same path rule, and the connector's own PATH,
// TEMP and TMP the code-page part of it (owner decision a, GC #15728);
// none may end in a backslash.
// The console (OEM) code page, which cmd.exe uses for `for /f` and pipes,
// is not checked: what a batch file does with its own output is beyond
// what this guards.
// Arguments and the value of every environment variable the agent
// controls keep the full rule:
// cmd.exe expands %NAME% before it parses a line, so a value holding
// " & is syntax wherever the batch uses it. A variable named as one of
// cmd.exe's own dynamic variables (%CD%, %ERRORLEVEL%, ...) is refused:
// it would replace what the batch reads there.
//
// The rule protects a batch file that quotes what it is given ("%~1",
// "%NAME%") or passes %* on, as npm's shims do. A batch that uses %~1
// bare, as in `if %~1==x`, can still be steered by spaces, which are
// allowed: that is the batch file's own bug.

// batchSecretOK reports whether a secret value can be given to a batch
// file in an environment variable: by the argument rule, on its bytes.
func batchSecretOK(v []byte) bool {
	for _, c := range v {
		if c < 0x20 || c >= 0x7f || strings.IndexByte(batchMeta, c) >= 0 {
			return false
		}
	}
	return len(v) == 0 || v[len(v)-1] != 0x5c // a backslash
}

// batchMeta are the ASCII characters cmd.exe reads as commands.
const batchMeta = `%&|<>^()!"`

// maxBatchCmdLine is cmd.exe's own limit on a command line, in
// characters (8,191), below CreateProcess's.
const maxBatchCmdLine = 8191

// isBatch reports whether path names a batch file.
func isBatch(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".cmd", ".bat":
		return true
	}
	return false
}

// batchText checks s, which names what it is ("argument 2", "the
// program's path", "the working folder"), and says which kind of
// character it holds; never the value itself.
func batchText(s, what string) error {
	for _, r := range s {
		switch {
		case r > 0x7e:
			if r == 0x7f {
				return argNotAllowed("%s holds a control character", what)
			}
			return argNotAllowed("%s holds a character outside ASCII", what)
		case r < 0x20:
			return argNotAllowed("%s holds a control character", what)
		case strings.ContainsRune(batchMeta, r):
			return argNotAllowed("%s holds %c", what, r)
		}
	}
	return nil
}

// batchPathTextCP checks the batch file's path or the working folder:
// ASCII by batchText's rule, and a character outside ASCII by what code
// page cp (the system's ANSI code page, which checkBatch reads; tests give
// one) turns it into. Each character outside ASCII is converted on its own
// with Windows's default best fit, so a DBCS second byte is seen as the
// byte it is. A conversion that fails refuses, fail closed.
func batchPathTextCP(s, what string, cp uint32) error {
	return batchPathCheck(s, what, cp, true)
}

// batchNonASCIICP is batchPathTextCP without the ASCII rule, for the
// connector's own PATH, TEMP and TMP: a --run-path under
// `C:\Program Files (x86)` puts ( and ) in PATH, so only what the code page
// makes of a character outside ASCII is checked there.
func batchNonASCIICP(s, what string, cp uint32) error {
	return batchPathCheck(s, what, cp, false)
}

// batchPathVar checks the value of one of the member's account folders
// (copiedNames: USERPROFILE, APPDATA, ...) with the path rule, or of the
// connector's PATH, TEMP or TMP (ascii false) with the code-page check
// only; neither may end in a backslash, which would escape cmd.exe's
// closing quote where the batch puts the variable in quotes.
func batchPathVar(name, value string, ascii bool, cp uint32) error {
	what := "the environment variable " + name
	if err := batchPathCheck(value, what, cp, ascii); err != nil {
		return err
	}
	if strings.HasSuffix(value, `\`) {
		return argNotAllowed("%s ends in a backslash", what)
	}
	return nil
}

// batchPathCheck: see batchPathTextCP. ascii false skips the ASCII rule.
// A character outside ASCII is also refused if it becomes / or :, which
// would change a path an ANSI program reads (U+2215 and U+2044 become /,
// U+0589 becomes : under code page 1252); ASCII / and : stay as they are.
func batchPathCheck(s, what string, cp uint32, ascii bool) error {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size <= 1 {
			return argNotAllowed("%s holds bytes that aren't UTF-8", what)
		}
		i += size
		if r < 0x80 {
			if ascii {
				if err := batchText(string(r), what); err != nil {
					return err
				}
			}
			continue
		}
		// A path is not secret, so the refusal names the code point.
		b, ok := ansiBytes(cp, r)
		if !ok {
			return argNotAllowed("%s holds U+%04X, which this system can't convert", what, r)
		}
		for _, c := range b {
			switch {
			case c < 0x20 || c == 0x7f:
				return argNotAllowed("%s holds U+%04X, which becomes a control character on this system", what, r)
			case c == '\\' || c == '/' || c == ':' || strings.IndexByte(batchMeta, c) >= 0:
				return argNotAllowed("%s holds U+%04X, which becomes %c on this system", what, r, c)
			}
		}
	}
	return nil
}

var procWideCharToMultiByte = windows.NewLazySystemDLL("kernel32.dll").NewProc("WideCharToMultiByte")

// ansiBytes is r in code page cp, as WideCharToMultiByte gives it with no
// flags (best fit on, the code page's default character for what has no
// mapping). false if the conversion fails.
func ansiBytes(cp uint32, r rune) ([]byte, bool) {
	// Call panics if the procedure can't be found: refuse instead.
	if procWideCharToMultiByte.Find() != nil {
		return nil, false
	}
	w := utf16.Encode([]rune{r})
	var buf [16]byte
	n, _, _ := procWideCharToMultiByte.Call(uintptr(cp), 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if n == 0 || int(n) > len(buf) {
		return nil, false
	}
	return buf[:n], true
}

// batchValue is batchText for a value cmd.exe puts between quotes it
// doesn't control: it can't end in a backslash either.
func batchValue(s, what string) error {
	if err := batchText(s, what); err != nil {
		return err
	}
	if strings.HasSuffix(s, `\`) {
		return argNotAllowed("%s ends in a backslash", what)
	}
	return nil
}

// cmdDynamicNames are the variables cmd.exe sets itself; an environment
// variable of the same name replaces what a batch reads there.
var cmdDynamicNames = []string{"CD", "DATE", "TIME", "RANDOM", "ERRORLEVEL", "CMDEXTVERSION",
	"CMDCMDLINE", "HIGHESTNUMANODENUMBER", "__CD__", "__APPDIR__"}

// connectorSet reports whether the connector sets name itself from the
// system (SystemRoot, windir, SystemDrive, PATHEXT), its configuration
// (PATH) or the run (the temp variables, NoDefaultCurrentDirectoryInExePath):
// its value is not the agent's. The minimal names copied from the
// connector's own environment (USERPROFILE, APPDATA, ...) are not among
// them: whoever started the connector set those, so a batch run checks
// them.
func connectorSet(name string) bool {
	for _, set := range [][]string{{"SystemRoot", "windir", "SystemDrive", "PATHEXT"}, tempNames, {"PATH", noCwdExeName}} {
		for _, n := range set {
			if sameName(n, name) {
				return true
			}
		}
	}
	return false
}

// checkBatch checks a batch run's path, working folder, arguments and
// environment. PATH, TEMP and TMP get the code-page check; the member's
// account folders (copiedNames) the path rule; every other variable's
// value the full rule, except the connector's other own variables
// (connectorSet) and those named in trusted (the secret's variable, the
// operator's --run-env names): fail closed, a variable not known to be
// trusted is the agent's. A refusal names the variable, never its value.
func checkBatch(path, dir string, args, env, trusted []string) error {
	// The system's ANSI code page, read once per run, never cached (it
	// changes only with a reboot, but the connector may run across one).
	// GetACP gives the system's code page, the one a program the batch
	// starts uses, only because the connector has no activeCodePage
	// manifest: with a UTF-8 one it would answer 65001 and pass everything.
	// TestNoActiveCodePageManifest and scripts/check-release-binaries fail
	// if one is added.
	cp := windows.GetACP()
	if err := batchPathTextCP(path, "the program's path", cp); err != nil {
		return err
	}
	if err := batchPathTextCP(dir, "the working folder", cp); err != nil {
		return err
	}
	if filepath.Dir(dir) == dir {
		return argNotAllowed("the working folder is a drive's root (cmd.exe's %%CD%% would end in a backslash)")
	}
	for i, a := range args {
		if err := batchValue(a, fmt.Sprintf("argument %d", i+1)); err != nil {
			return err
		}
	}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		for _, d := range cmdDynamicNames {
			if sameName(d, name) {
				return argNotAllowed("the environment variable %s is one cmd.exe sets itself", name)
			}
		}
		var err error
		switch {
		case sameName(name, "PATH") || containsName(tempNames, name):
			// The connector's own, from its configuration and the run:
			// the code-page check only (batchNonASCIICP).
			err = batchPathVar(name, value, false, cp)
		case connectorSet(name) || containsName(trusted, name):
			continue
		case containsName(copiedNames, name):
			// The member's own account folders, copied from the
			// connector's environment: the path rule (owner decision a,
			// GC #15728), so an account name such as José runs.
			if sameName(name, "HOMEPATH") && value == `\` {
				// A domain account whose home folder is a mapped drive
				// (HOMEDRIVE=H:) has HOMEPATH=\, the drive's root. Allowed
				// exactly so (owner decision a, GC #15742); any other
				// value, and every other variable, keeps the rule.
				// Accepted with it: a batch file that writes
				// "%HOMEDRIVE%%HOMEPATH%" gives "H:\", which a program
				// using the C runtime's argument rules reads as an
				// escaped quote. npm's shims don't write it.
				continue
			}
			err = batchPathVar(name, value, true, cp)
		default:
			err = batchValue(value, "the environment variable "+name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if sameName(n, name) {
			return true
		}
	}
	return false
}

func argNotAllowed(format string, a ...any) error {
	return &Error{Code: CodeArgumentNotAllowed, Msg: TextArgumentNotAllowed + " (" + fmt.Sprintf(format, a...) + ")"}
}

// batchCmdLine is cmd.exe's command line for a batch run: /d (no AutoRun
// commands from the registry), /v:off (no ! expansion, whatever the
// registry says), /e:on (command extensions on, whatever the registry
// says: batch files such as npm's shims need %~dp0 and setlocal), /s /c
// and the whole command in one more pair of quotes, which /s strips. The parts were checked by checkBatch.
func batchCmdLine(cmdExe, bat string, args []string) string {
	var b strings.Builder
	b.WriteString(`"` + cmdExe + `" /d /e:on /v:off /s /c ""` + bat + `"`)
	for _, a := range args {
		b.WriteString(` "` + a + `"`)
	}
	b.WriteString(`"`)
	return b.String()
}

// cmdExePath is System32's cmd.exe, from the system's own directory
// (GetSystemDirectory), never from an inherited ComSpec.
func cmdExePath() (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil || dir == "" || !filepath.IsAbs(dir) {
		return "", runFailed("the system directory can't be found")
	}
	return filepath.Join(filepath.Clean(dir), "cmd.exe"), nil
}

// checkBatchFormat accepts a batch file's first bytes: anything but a
// Windows program (an MZ header) named as one. (chosen; not in the spec)
func checkBatchFormat(head []byte) error {
	if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' {
		return fmt.Errorf("is a Windows program named as a batch file")
	}
	return nil
}

// symlinkCapable is canCreateSymlinks, replaced by tests.
var symlinkCapable = canCreateSymlinks

// batchMayRun: cmd.exe reads a batch file by path for each command. While
// the file is held it can't be written, renamed or deleted, nor can a
// folder above it be renamed, and Start checks before the resume that the
// path names it. What's left is a symbolic link set on the held file
// itself while it runs, which needs the symbolic-link privilege or
// Developer Mode. So when this user can make symbolic links, only a batch
// file that only an administrator can change is run, pinned or not.
// (chosen; not in the spec)
func batchMayRun(path string) error {
	// A service without the separate-account rules: refused before
	// anything else (serviceTokenGuard).
	if err := serviceTokenGuard(); err != nil {
		return notFound("%s isn't run: %v", path, err)
	}
	err := checkProgram(path)
	if err == nil {
		return nil
	}
	// Under the service the capability below would be the service's, not
	// the member's: only a batch file only an administrator can change
	// runs there.
	if serviceRules.Load() {
		return notFound("%s isn't run: %v", path, err)
	}
	capable, err := symlinkCapable()
	if err != nil || capable {
		return notFound("%s can be changed by this user, who can also make symbolic links (Developer Mode or the privilege), "+
			"so a link set on it while cmd.exe runs it could redirect the run. Only a batch file that only an administrator can change is run then", path)
	}
	return nil
}

// canCreateSymlinks reports whether this process's user can make
// symbolic links: Developer Mode is on, or the token holds
// SeCreateSymbolicLinkPrivilege (enabled or not). A check that fails
// counts as capable (fail closed).
func canCreateSymlinks() (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock`, registry.QUERY_VALUE)
	switch {
	case err == nil:
		v, _, verr := k.GetIntegerValue("AllowDevelopmentWithoutDevLicense")
		k.Close()
		if verr == nil && v != 0 {
			return true, nil
		}
		if verr != nil && verr != registry.ErrNotExist {
			return true, verr
		}
	case err != registry.ErrNotExist:
		return true, err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeCreateSymbolicLinkPrivilege"), &luid); err != nil {
		return true, err
	}
	tok := windows.GetCurrentProcessToken()
	var n uint32
	windows.GetTokenInformation(tok, windows.TokenPrivileges, nil, 0, &n)
	if n == 0 {
		return true, errors.New("the token's privileges can't be read")
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return true, err
	}
	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	for _, a := range tp.AllPrivileges() {
		if a.Luid == luid {
			return true, nil
		}
	}
	return false, nil
}

// shimFor: an absolute path without an extension that names a regular
// file which is not a Windows program, with <path>.cmd beside it, is run
// as that .cmd: npm installs a sh script and a .cmd of the same name. Only
// .cmd is tried; no .bat, .ps1 or PATHEXT walk. (AGENT-PLAN §4.9)
func shimFor(path string) (string, bool) {
	if filepath.Ext(path) != "" {
		return "", false
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	var head [2]byte
	n, _ := io.ReadFull(f, head[:])
	f.Close()
	if n == 2 && head[0] == 'M' && head[1] == 'Z' {
		return "", false
	}
	cmd := path + ".cmd"
	if fi, err := os.Stat(cmd); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	return cmd, true
}
