// Package run holds the pure parts of the run way of leash.run_with_secret
// (AGENT-PLAN §4.9, "Run"): finding the program, building the process
// environment, checking the operator's --run-path and --run-env values,
// and the {secret_file} substitution. It starts nothing; the per-run
// directories and the secret file are in internal/state.
package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
)

// Wire codes of the errors this package returns.
const (
	CodeProgramNotFound = "program_not_found"
	CodeBadRequest      = "bad_request"
	CodeEnvNotAllowed   = "env_not_allowed"
	CodeRunFailed       = "run_failed"
)

// CodeArgumentNotAllowed is a batch run refused for an argument, its path
// or its working folder.
const CodeArgumentNotAllowed = "argument_not_allowed"

// ErrArgumentNotAllowed is a sentinel for errors.Is.
var ErrArgumentNotAllowed error = &Error{Code: CodeArgumentNotAllowed}

// TextArgumentNotAllowed is the refusal shown to the agent. (NEW text)
const TextArgumentNotAllowed = "This program is a Windows batch file (.cmd or .bat), which runs through cmd.exe. " +
	"Its arguments and the environment variables the request sets can't hold any of " +
	"% & | < > ^ ( ) ! \" or a control character, or any character outside ASCII, and can't end in a backslash. " +
	"Its path, its working folder and the folders from your account it is given (such as APPDATA) can't hold those " +
	"ASCII characters or a control character, and none of the folders it gets, the PATH it searches included, can hold " +
	"a character this system turns into one of them or into a slash, backslash or colon (such as a full-width quotation mark). " +
	"A variable can't be named as one cmd.exe sets itself, such as CD or ERRORLEVEL. " +
	"Pass a value in a file instead, or move the program to another folder."

// TextSecretNotForBatch refuses a secret given to a batch file in an
// environment variable when cmd.exe would read some of its characters:
// expanded as %NAME%, it would be syntax, and fragments could show in
// cmd.exe's errors. It names nothing of the value. (NEW text)
const TextSecretNotForBatch = "This program is a Windows batch file (.cmd or .bat), and the secret's value can't be given to it in an environment variable: " +
	"cmd.exe would read some of its characters as commands. Give it to this program as a file (how: file) instead."

// Error carries a wire code and a message that holds no secret value.
// Names is the body of env_not_allowed ({names}).
type Error struct {
	Code  string
	Msg   string
	Names []string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

// Is matches on the code, so errors.Is(err, ErrBadRequest) is true for
// every bad_request error.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Msg == "" && t.Code == e.Code
}

// Sentinels for errors.Is.
var (
	ErrProgramNotFound error = &Error{Code: CodeProgramNotFound}
	ErrBadRequest      error = &Error{Code: CodeBadRequest}
	ErrEnvNotAllowed   error = &Error{Code: CodeEnvNotAllowed}
	ErrRunFailed       error = &Error{Code: CodeRunFailed}
)

// Code returns the wire code of err, or "" if it is not an *Error.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func notFound(format string, a ...any) error {
	return &Error{Code: CodeProgramNotFound, Msg: fmt.Sprintf(format, a...)}
}

func runFailed(format string, a ...any) error {
	return &Error{Code: CodeRunFailed, Msg: fmt.Sprintf(format, a...)}
}

func badRequest(format string, a ...any) error {
	return &Error{Code: CodeBadRequest, Msg: fmt.Sprintf(format, a...)}
}

// Limits of the request and of the startup flags.
const (
	MaxRequestEnv   = 32
	MaxEnvValueLen  = 4096
	MaxRunEnvNames  = 32
	MaxRunPathDirs  = 16
	maxNameLen      = 64
	secretFileToken = "{secret_file}"
)

var nameRE = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// ValidName reports whether name may be used for a request env variable
// or the secret's variable: it passes the base rule (checkBaseName) and is
// none of the variables that make a program load other code or send its
// traffic elsewhere (loaderPrefixes, loaderNames). On Windows the
// forbidden checks ignore case.
func ValidName(name string) bool { return checkName(name) == nil }

func checkName(name string) error {
	if err := checkBaseName(name); err != nil {
		return err
	}
	// A request's or the secret's name: every system's minimal names too.
	for _, f := range allMinimalNames {
		if strings.EqualFold(f, name) {
			return badRequest("variable name %q is not allowed", name)
		}
	}
	for _, p := range loaderPrefixes {
		if strings.HasPrefix(name, p) {
			return badRequest("variable name %q is not allowed", name)
		}
	}
	for _, f := range append(loaderNames, platformLoaderNames...) {
		if sameName(f, name) {
			return badRequest("variable name %q is not allowed", name)
		}
	}
	return nil
}

// checkBaseName is the name rule of AGENT-PLAN §4.9 alone: it matches
// ^[A-Z_][A-Z0-9_]{0,63}$, is not in this system's minimal set, PATH,
// TMPDIR, TEMP or TMP, and does not start with LD_ or DYLD_. The operator's --run-env
// names get this rule only, not the longer lists (owner decision,
// 2026-11-05).
func checkBaseName(name string) error {
	if len(name) > maxNameLen || !nameRE.MatchString(name) {
		return badRequest("variable name %q is not allowed", shorten(name))
	}
	for _, p := range []string{"LD_", "DYLD_"} {
		if strings.HasPrefix(name, p) {
			return badRequest("variable name %q is not allowed", name)
		}
	}
	for _, f := range forbiddenNames() {
		if strings.EqualFold(f, name) {
			return badRequest("variable name %q is not allowed", name)
		}
	}
	return nil
}

func shorten(s string) string {
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}

// loaderPrefixes and loaderNames: variables that make a program load or
// run other code (the dynamic loader's, and language runtimes' and tools'
// own), or send its traffic elsewhere or make it trust another
// certificate. A request can't set them, even when the item's binding
// lists them: a backstop under that allowlist, since a list like this
// can't be complete (VAULT-MESSAGING §10.11; owner decisions,
// 2026-11-05). Names are upper case, as the name rule requires. The whole
// GIT_ family is refused because git reads many of them as commands. The
// operator's --run-env names are not checked against these lists (owner
// decision, 2026-11-05).
//
// The names and prefixes marked VAULT-MESSAGING 0.86.4 below came in with
// that erratum; they too apply to the request's env (listed or not) and
// not to --run-env.
var loaderPrefixes = []string{"LD_", "DYLD_", "GIT_", "COR_PROFILER", "CORECLR_", "DOTNET_",
	// VAULT-MESSAGING 0.86.4 §10.11.
	"LUA_INIT_", "NPM_CONFIG_", "PIP_",
}

var loaderNames = []string{
	"NODE_OPTIONS", "NODE_PATH", "BASH_ENV", "ENV",
	"PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB",
	"PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "RUBYOPT", "RUBYLIB",
	"XDG_CONFIG_HOME", "GCONV_PATH", "AWS_CONFIG_FILE", "KUBECONFIG", "COMSPEC", "PSMODULEPATH", "SHELL",
	"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
	"LESSOPEN", "PAGER", "EDITOR", "VISUAL", "SSH_ASKPASS", "SUDO_ASKPASS",
	"GOFLAGS", "RUSTC_WRAPPER",
	// Names that send a program's traffic elsewhere or make it trust
	// another certificate.
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
	"NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
	// VAULT-MESSAGING 0.86.4 §10.11: OpenSSL's configuration and modules,
	// its key log, more configuration and data folders, Electron run as
	// Node, and other runtimes' and editors' start-up code.
	"OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES", "SSLKEYLOGFILE",
	"XDG_CONFIG_DIRS", "XDG_DATA_HOME", "XDG_DATA_DIRS", "ELECTRON_RUN_AS_NODE",
	"PYTHONWARNINGS", "LUA_INIT", "VIMINIT", "EXINIT", "CLASSPATH",
	// Windows's compatibility layer, which can make a program load shims,
	// and the folders Windows programs find their own files in: refused on
	// every system, so the vault needs no knowledge of the connector's
	// (VAULT-MESSAGING 0.86.4 §10.11).
	"__COMPAT_LAYER", "PROGRAMFILES", "COMMONPROGRAMFILES", "PROGRAMDATA",
}

// allMinimalNames are the minimal sets of every system: a request's or the
// secret's variable is refused the same way whichever system the
// connector runs on, as the vault refuses it (VAULT-MESSAGING §10.11).
var allMinimalNames = []string{
	"HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
	"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATHEXT",
	"USERPROFILE", "USERNAME", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
}

// forbiddenNames are this system's minimal set and the variables the
// connector sets: refused for every name, the operator's --run-env
// names included (AGENT-PLAN §4.9).
func forbiddenNames() []string {
	out := append([]string{}, minimalNames...)
	return append(out, "PATH", "TMPDIR", "TEMP", "TMP")
}

// UnlistedEnv returns the names of the request's env that the bound
// program's entry does not list (the catalog's `env`; VAULT-MESSAGING
// §10.11, AGENT-PLAN §4.9 "An allowlist for the request's env"), each
// once, in the request's order. With no listed names (an unbound item, or
// an entry with an empty list) every name is unlisted.
func UnlistedEnv(listed []string, request []Var) []string {
	var out []string
	for _, v := range request {
		if !contains(listed, v.Name) && !contains(out, v.Name) {
			out = append(out, v.Name)
		}
	}
	return out
}

// CheckEnvAllowed is the connector's check before it sends item.run, in
// the vault's order: the request's env as Env checks it first (the count,
// each value's length and NUL bytes, and the name rule, where the
// code-loading names are refused even when listed: bad_request), then
// the allowlist (env_not_allowed, with the unlisted names as {names}).
// Names are not values: they may be shown and logged.
func CheckEnvAllowed(listed []string, request []Var) error {
	if err := checkRequestEnv(request); err != nil {
		return err
	}
	if names := UnlistedEnv(listed, request); len(names) > 0 {
		return &Error{Code: CodeEnvNotAllowed, Names: names,
			Msg: "the program's binding does not allow the variables " + strings.Join(names, ", ")}
	}
	return nil
}

// CheckRequestEnv is the request's env as Env checks it, without an
// allowlist (the service's tool, where the vault checks the allowlist:
// env_not_allowed): the count, each name by the rule, each value's
// length and NUL bytes (bad_request). Names are not values: its errors
// may be shown and logged.
func CheckRequestEnv(request []Var) error { return checkRequestEnv(request) }

// checkRequestEnv checks the request's env: at most MaxRequestEnv
// variables, each name by the rule, each value at most MaxEnvValueLen
// bytes with no NUL byte (bad_request).
func checkRequestEnv(request []Var) error {
	if len(request) > MaxRequestEnv {
		return badRequest("env has %d variables, at most %d", len(request), MaxRequestEnv)
	}
	for _, v := range request {
		if err := checkName(v.Name); err != nil {
			return err
		}
		if len(v.Value) > MaxEnvValueLen {
			return badRequest("value of %s is longer than %d bytes", v.Name, MaxEnvValueLen)
		}
		if strings.IndexByte(v.Value, 0) >= 0 {
			return badRequest("value of %s holds a NUL byte", v.Name)
		}
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Var is one environment variable.
type Var struct{ Name, Value string }

// Spec says what the process environment is made of.
type Spec struct {
	// Tmp is the run's tmp directory (TMPDIR, or TEMP and TMP).
	Tmp string
	// RunPath is the operator's --run-path directories, appended to
	// the fixed search path in PATH.
	RunPath []string
	// RunEnv is the operator's --run-env names, copied from the
	// connector's environment when present there.
	RunEnv []string
	// Listed is the bound program's env allowlist, the catalog entry's
	// `env`; empty for an unbound item. Env refuses a request name not
	// in it (env_not_allowed), as CheckEnvAllowed does.
	Listed []string
	// Request is the request's env, in order.
	Request []Var
	// SecretName is the secret's variable for how env or file; "" for
	// stdin. Its value is not in what Env returns: Start adds it from
	// StartSpec.Secret, as bytes it can clear (AGENT-PLAN §4.9).
	SecretName string
}

// TrustedNames are the variables of the environment Env builds from spec
// whose values the agent does not set: the operator's --run-env names
// and the secret's variable. (StartSpec.Trusted)
func (spec Spec) TrustedNames() []string {
	out := append([]string(nil), spec.RunEnv...)
	if spec.SecretName != "" {
		out = append(out, spec.SecretName)
	}
	return out
}

// Env builds the process environment as KEY=VALUE strings: the minimal
// set copied from lookup when present, PATH and the temp variables set
// by the connector, the --run-env names, the request's env, then the
// secret's variable, which Start adds. Nothing else is inherited. lookup
// is os.LookupEnv in the connector. The request's env is checked as
// CheckEnvAllowed checks it, against spec.Listed, so no caller can build a
// run's environment past the allowlist; and it can't name a --run-env
// variable or the secret's, whose values are trusted (TrustedNames), nor
// can a --run-env name be the secret's.
func Env(spec Spec, lookup func(string) (string, bool)) ([]string, error) {
	if err := CheckEnvAllowed(spec.Listed, spec.Request); err != nil {
		return nil, err
	}
	if spec.SecretName != "" {
		if err := checkName(spec.SecretName); err != nil {
			return nil, err
		}
	}
	if err := CheckRunEnv(spec.RunEnv); err != nil {
		return nil, badRequest("%v", err)
	}
	for _, v := range spec.Request {
		for _, n := range spec.TrustedNames() {
			if sameName(v.Name, n) {
				return nil, badRequest("the request's env names %s, which the operator's --run-env or the secret's variable uses", v.Name)
			}
		}
	}
	for _, n := range spec.RunEnv {
		if spec.SecretName != "" && sameName(n, spec.SecretName) {
			return nil, badRequest("the secret's variable %s is also a --run-env name", n)
		}
	}
	if spec.Tmp == "" {
		return nil, badRequest("no tmp directory")
	}

	var out []Var
	set := func(name, value string) {
		for i := range out {
			if sameName(out[i].Name, name) {
				out[i].Value = value
				return
			}
		}
		out = append(out, Var{name, value})
	}
	for _, n := range copiedNames {
		if v, ok := lookup(n); ok {
			set(n, v)
		}
	}
	sys, err := systemVars()
	if err != nil {
		return nil, err
	}
	for _, v := range sys {
		set(v.Name, v.Value)
	}
	set("PATH", SearchPath(spec.RunPath))
	for _, n := range tempNames {
		set(n, spec.Tmp)
	}
	for _, n := range spec.RunEnv {
		if v, ok := lookup(n); ok {
			set(n, v)
		}
	}
	for _, v := range spec.Request {
		set(v.Name, v.Value)
	}
	env := make([]string, len(out))
	for i, v := range out {
		env[i] = v.Name + "=" + v.Value
	}
	return env, nil
}

// SearchPath returns the value of PATH for the process: the fixed search
// path, then the operator's directories.
func SearchPath(runPath []string) string {
	dirs := append(FixedPath(), runPath...)
	return strings.Join(dirs, string(os.PathListSeparator))
}

// CheckRunPaths checks the operator's --run-path values: at most 16,
// each an absolute path of an existing directory, with no path list
// separator in it.
//
// It returns the directories with links resolved: those, not the values as
// given, are what Resolve and the run's PATH use, so a link repointed after
// the check changes nothing.
func CheckRunPaths(paths []string) ([]string, error) {
	if len(paths) > MaxRunPathDirs {
		return nil, fmt.Errorf("--run-path: %d directories, at most %d", len(paths), MaxRunPathDirs)
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if err := checkAbsDir(p); err != nil {
			return nil, fmt.Errorf("--run-path %q: %w", p, err)
		}
		real, err := checkNotWritable(p)
		if err != nil {
			return nil, fmt.Errorf("--run-path %q: %w", p, err)
		}
		// The resolved directory is the one used: it must pass the same
		// rules (no path list separator in it, a directory).
		if err := checkAbsDir(real); err != nil {
			return nil, fmt.Errorf("--run-path %q resolves to %q, which %w", p, real, err)
		}
		if err := checkNotRoot(real); err != nil {
			return nil, fmt.Errorf("--run-path %q: %w", p, err)
		}
		out = append(out, real)
	}
	return out, nil
}

// checkNotRoot refuses a drive's or a share's root on Windows: as the
// last run path it would end PATH in a backslash, which a batch run
// refuses (batch_windows.go), so every batch run would fail far from the
// cause. A POSIX root ends no PATH in a backslash and stays allowed.
func checkNotRoot(dir string) error {
	if runtime.GOOS == "windows" && filepath.Dir(dir) == dir {
		return errors.New("a drive's or share's root can't be a run path; name a folder on it")
	}
	return nil
}

// checkNotWritable refuses a --run-path directory that the connector's own
// user could change, through the directory or any of its parents up to the
// root (owner decision, 2026-11-05): an agent running as that user could
// otherwise swap a bound program and receive the secret without a prompt.
// Links are resolved first, so the real directories are the ones checked.
func checkNotWritable(p string) (string, error) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("can't be resolved: %w", err)
	}
	if err := unchangeable(real, 1); err != nil {
		return "", err
	}
	return real, nil
}

// unchangeable checks a resolved path (links followed) and every directory
// above it, up to the root: none may be changeable by the connector's own
// user (owner, write access, ACLs, reparse points; see writable). Owner
// decisions of 2026-11-05: for --run-path directories, and at every run for
// the program itself and the folders above it, on the fixed path too.
//
// The first own entries (the --run-path directory: 1; a program and its
// folder: 2) must refuse every changing right, adding files included: a
// file added to a program's own folder is loaded by it (a DLL found in the
// application's folder first, on Windows). Folders above those need only
// refuse what replaces them (renaming, deleting, changing access).
func unchangeable(real string, own int) error {
	for p, i := real, 0; ; p, i = filepath.Dir(p), i+1 {
		parent := i >= own
		if serviceRules.Load() {
			if err := adminOnlyAt(p, parent); err != nil {
				if i > 0 {
					return fmt.Errorf("its folder %s %w; it must be one only an administrator can change", p, err)
				}
				return fmt.Errorf("%s %w; it must be one only an administrator can change", p, err)
			}
			if filepath.Dir(p) == p {
				return nil
			}
			continue
		}
		w, err := writableAt(p, parent)
		if err != nil {
			return fmt.Errorf("%s %w", p, err)
		}
		if w {
			if i > 0 {
				return fmt.Errorf("its folder %s can be changed by this connector's user, or by others; it must be one only an administrator can change", p)
			}
			return fmt.Errorf("%s can be changed by this connector's user, or by others; it must be one only an administrator can change", p)
		}
		if filepath.Dir(p) == p {
			return nil
		}
	}
}

// AdminOnlyFolders checks dir and every folder above it, up to the root,
// by the separate-account rule (adminOnlyAt, whatever serviceRules says):
// dir itself must be one no one but an administrator can change in any
// way, adding a file included, and each folder above it one no one else
// can replace. No link is followed: a junction or other reparse point at
// any level is refused. dir must be a clean absolute path. It is the
// installer's check of the folder it puts the program in (AGENT-PLAN §6
// A5.5: "every folder up the path checked as the --run-path rule does").
// The files and links already in dir are checked too, strictly (installEntriesAt:
// no other account allowed, no system-directory exception): the program
// loads what sits beside it. A path
// Windows would read as another (a name ending in a dot or a space, a
// stream after a colon, a short name with a tilde) is refused, so the
// folder checked is the one the path names when it is written down.
// It is built for Windows; elsewhere it refuses.
func AdminOnlyFolders(dir string) error { return adminOnlyWalk(dir, false) }

// AdminOnlyAncestors is AdminOnlyFolders for the folders above one the
// installer is about to make: dir and each folder above it must be one no
// one but an administrator can replace, and what dir already holds is not
// checked (other programs' folders sit beside the one it makes).
func AdminOnlyAncestors(dir string) error { return adminOnlyWalk(dir, true) }

// adminOnlyWalk is AdminOnlyFolders' walk; with ancestors, every level
// gets the rule for a folder above and dir's entries are not checked.
func adminOnlyWalk(dir string, ancestors bool) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("%q is not a clean absolute path", dir)
	}
	rest := strings.TrimPrefix(dir, filepath.VolumeName(dir))
	if strings.ContainsAny(rest, ":~") {
		return fmt.Errorf("%q has a colon or a tilde in a name; name the folder by its full name", dir)
	}
	for _, name := range strings.Split(rest, string(filepath.Separator)) {
		if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
			return fmt.Errorf("%q has a name ending in a dot or a space; name the folder by its full name", dir)
		}
	}
	for p, i := dir, 0; ; p, i = filepath.Dir(p), i+1 {
		if err := adminOnlyAt(p, ancestors || i > 0); err != nil {
			if ancestors || i > 0 {
				return fmt.Errorf("its folder %s %w; it must be one only an administrator can change", p, err)
			}
			return fmt.Errorf("%s %w; it must be one only an administrator can change", p, err)
		}
		if filepath.Dir(p) == p {
			if ancestors {
				return nil
			}
			return installEntriesAt(dir)
		}
	}
}

// dirAttributeAt is dirAttribute, replaced by tests.
var dirAttributeAt = dirAttribute

// installEntriesAt is installEntries, replaced by tests of the walk.
var installEntriesAt = installEntries

// maxTreeEntries bounds the entries AdminOnlyTree checks below its root;
// a tree holding more is refused rather than checked in part. (chosen;
// not in the spec) Git for Windows 2.56 holds about 9,600. A variable for
// its test.
var maxTreeEntries = 50000

// TreeError is AdminOnlyTree's refusal of entries below or at its root:
// how many were refused and, for the first maxTreeListed, which and why.
type TreeError struct {
	Root    string
	Count   int
	Refused []TreeEntry
}

// TreeEntry is one refused entry of a tree.
type TreeEntry struct {
	Path string
	Err  error
}

// maxTreeListed bounds the refused entries a TreeError names.
const maxTreeListed = 20

func (e *TreeError) Error() string {
	first := e.Refused[0]
	return fmt.Sprintf("%d entries of %s can be changed by an account other than an administrator's; the first: %s %v",
		e.Count, e.Root, first.Path, first.Err)
}

// AdminOnlyTree applies the separate-account rule to root and to every
// folder, file and link below it, at any depth, and the rule for a
// folder above to each folder above root: each entry one no one but an
// administrator can change in any way (no other account allowed, no
// system-directory exception), and no link or other reparse point
// anywhere, none followed. It goes on past a refused entry, so that its
// *TreeError counts them all; a folder that can't be listed, or more
// than maxTreeEntries entries, ends it with a plain error. It is the git
// transfer's check of git's whole installation (AGENT-PLAN §4.9 "Git
// transfers", "Which git"). skip, if not nil, names entries below root
// (by their path relative to it) that are passed by, never opened, when
// they lack the directory attribute; a folder, junction or folder link
// of such a name is checked like any other (AGENT-PLAN 0.1.48). An entry
// whose attributes can't be read is checked. ctx's end stops the walk
// between two entries; its error is then ctx's, never a pass.
func AdminOnlyTree(ctx context.Context, root string, skip func(rel string) bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// root's name by the same rules as AdminOnlyFolders' (no short name,
	// stream or trailing dot), then the folders above it.
	if err := AdminOnlyAncestors(root); err != nil {
		return err
	}
	te := &TreeError{Root: root}
	refuse := func(p string, err error) {
		te.Count++
		if len(te.Refused) < maxTreeListed {
			te.Refused = append(te.Refused, TreeEntry{Path: p, Err: err})
		}
	}
	if err := adminOnlyAt(root, false); err != nil {
		refuse(root, err)
	}
	n := 0
	var walk func(dir string) error
	walk = func(dir string) error {
		f, err := os.Open(dir)
		if err != nil {
			return fmt.Errorf("the folder %s can't be listed: %w", dir, err)
		}
		entries, err := f.ReadDir(maxTreeEntries - n + 1)
		f.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("the folder %s can't be listed: %w", dir, err)
		}
		n += len(entries)
		if n > maxTreeEntries {
			return fmt.Errorf("%s holds more than %d entries, too many to check", root, maxTreeEntries)
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			p := filepath.Join(dir, e.Name())
			if skip != nil {
				if rel, err := filepath.Rel(root, p); err == nil && skip(rel) {
					if dir, err := dirAttributeAt(e); err == nil && !dir {
						continue
					}
				}
			}
			err := adminOnlyAt(p, false)
			if err != nil {
				refuse(p, err)
			}
			// A plain folder that passed is walked; a link or other
			// reparse point was refused above and is never followed.
			if err == nil && e.IsDir() && e.Type()&fs.ModeSymlink == 0 && e.Type()&fs.ModeIrregular == 0 {
				if err := walk(p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if te.Count == 0 {
		if err := walk(root); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if te.Count > 0 {
		return te
	}
	return nil
}

// writableAt is writable, replaced by tests of the levels.
var writableAt = writable

// serviceRules is set in the separate-account mode (UseServiceRules),
// before any run-path check or run. Then a folder or program passes only
// if no one but an administrator can change it, judged on its security
// descriptor alone (adminOnlyAt), not on the connector's own token: under
// the service that token is the service's, and a folder the member can
// change would otherwise pass (AGENT-PLAN §4.9; AGENT-SEPARATE-ACCOUNT §3,
// "The operator's flags"). A pin no longer stands in for the check
// (resolve.go, checked).
var serviceRules atomic.Bool

// adminOnlyAt is the separate-account rule for one level, replaced by
// tests of the walk.
var adminOnlyAt = adminOnlyLevel

// programUnchangeable is unchangeable for a resolved program: the file and
// its own folder get the full rule. Under the separate-account rules every
// file and link directly in the program's folder is checked too
// (folderEntriesAt; the owner's a, Ground Control #21653): a program loads
// what sits beside it. Plain subfolders are not checked.
func programUnchangeable(real string) error {
	if err := unchangeable(real, 2); err != nil {
		return err
	}
	if serviceRules.Load() {
		return folderEntriesAt(filepath.Dir(real))
	}
	return nil
}

// folderEntriesAt is folderEntries, replaced by tests of the walk.
var folderEntriesAt = folderEntries

// CheckRunEnv checks the operator's --run-env names: at most 32, each
// valid by the same rule as a request's env names.
func CheckRunEnv(names []string) error {
	if len(names) > MaxRunEnvNames {
		return fmt.Errorf("--run-env: %d names, at most %d", len(names), MaxRunEnvNames)
	}
	for _, n := range names {
		if err := checkBaseName(n); err != nil {
			return fmt.Errorf("--run-env %q: not an allowed variable name", shorten(n))
		}
	}
	return nil
}

// CheckRunVars checks the run variables of the separate-account mode,
// which come with their values from the service's run configuration,
// never from its environment (AGENT-SEPARATE-ACCOUNT §3): the names as
// CheckRunEnv checks them, each once, and each value at most
// MaxEnvValueLen bytes with no NUL byte. Its errors name a variable, never
// its value.
func CheckRunVars(vars []Var) error {
	names := make([]string, len(vars))
	for i, v := range vars {
		names[i] = v.Name
	}
	if err := CheckRunEnv(names); err != nil {
		return err
	}
	for i, v := range vars {
		for _, w := range vars[:i] {
			if sameName(v.Name, w.Name) {
				return fmt.Errorf("--run-env %s: named twice", v.Name)
			}
		}
		if len(v.Value) > MaxEnvValueLen {
			return fmt.Errorf("--run-env %s: its value is longer than %d bytes", v.Name, MaxEnvValueLen)
		}
		if strings.IndexByte(v.Value, 0) >= 0 {
			return fmt.Errorf("--run-env %s: its value holds a NUL byte", v.Name)
		}
	}
	return nil
}

func checkAbsDir(p string) error {
	if p == "" || strings.IndexByte(p, 0) >= 0 {
		return errors.New("is empty or invalid")
	}
	if !filepath.IsAbs(p) {
		return errors.New("is not an absolute path")
	}
	if strings.ContainsRune(p, os.PathListSeparator) {
		return errors.New("holds a path list separator")
	}
	fi, err := os.Stat(p)
	if err != nil {
		return errors.New("does not exist")
	}
	if !fi.IsDir() {
		return errors.New("is not a directory")
	}
	return nil
}

// SubstituteSecretFile returns a copy of argv with each element that is
// exactly {secret_file} replaced by path.
func SubstituteSecretFile(argv []string, path string) []string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a == secretFileToken {
			a = path
		}
		out[i] = a
	}
	return out
}
