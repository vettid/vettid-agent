package run

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// platform-specific expected minimal set, written out here and not taken
// from the implementation.
func wantMinimal() []string {
	if runtime.GOOS == "windows" {
		return []string{"SystemRoot", "SystemDrive", "windir", "PATHEXT", "USERPROFILE",
			"USERNAME", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA"}
	}
	return []string{"HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ"}
}

func wantTemp() []string {
	if runtime.GOOS == "windows" {
		return []string{"TEMP", "TMP"}
	}
	return []string{"TMPDIR"}
}

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func envMap(t *testing.T, env []string) map[string]string {
	t.Helper()
	m := map[string]string{}
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			t.Fatalf("malformed entry %q", e)
		}
		if _, dup := m[k]; dup {
			t.Fatalf("duplicate %s", k)
		}
		m[k] = v
	}
	return m
}

func TestEnvExactSet(t *testing.T) {
	tmp := t.TempDir()
	rp := t.TempDir()
	connector := map[string]string{
		"HTTP_PROXY": "decoy", "AWS_SECRET_ACCESS_KEY": "decoy", "LD_PRELOAD": "decoy",
		"MCP_TOKEN": "decoy", "OPERATOR_ALLOWED": "op-value", "OPERATOR_ABSENT_OK": "",
	}
	delete(connector, "OPERATOR_ABSENT_OK")
	for _, n := range wantMinimal() {
		connector[n] = "min-" + n
	}
	spec := Spec{
		Tmp:        tmp,
		RunPath:    []string{rp},
		RunEnv:     []string{"OPERATOR_ALLOWED", "OPERATOR_MISSING"},
		Listed:     []string{"REQ_ONE", "REQ_TWO"},
		Request:    []Var{{"REQ_ONE", "1"}, {"REQ_TWO", "two"}},
		SecretName: "THE_SECRET",
	}
	env, err := Env(spec, mapLookup(connector))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"PATH":             SearchPath([]string{rp}),
		"OPERATOR_ALLOWED": "op-value",
		"REQ_ONE":          "1", "REQ_TWO": "two",
	}
	for _, n := range wantMinimal() {
		want[n] = "min-" + n
	}
	// On Windows the system's own values replace the connector's.
	sys, err := systemVars()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range sys {
		want[v.Name] = v.Value
	}
	for _, n := range wantTemp() {
		want[n] = tmp
	}
	got := envMap(t, env)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("environment\n got %v\nwant %v", got, want)
	}
	if !strings.HasSuffix(got["PATH"], string(os.PathListSeparator)+rp) {
		t.Errorf("PATH %q does not end with the run-path directory", got["PATH"])
	}
	// Order: minimal, PATH and temp, run-env, request (the secret is
	// added by Start).
	idx := func(prefix string) int {
		for i, e := range env {
			if strings.HasPrefix(e, prefix+"=") {
				return i
			}
		}
		return -1
	}
	order := []string{wantMinimal()[0], "PATH", wantTemp()[0], "OPERATOR_ALLOWED", "REQ_ONE", "REQ_TWO"}
	for i := 1; i < len(order); i++ {
		if idx(order[i-1]) >= idx(order[i]) {
			t.Errorf("%s should come before %s in %v", order[i-1], order[i], env)
		}
	}
}

func TestEnvNothingInherited(t *testing.T) {
	t.Setenv("VETTID_DECOY_VAR", "decoy")
	t.Setenv("HTTPS_PROXY", "decoy")
	env, err := Env(Spec{Tmp: t.TempDir()}, os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"PATH": true}
	for _, n := range append(wantMinimal(), wantTemp()...) {
		allowed[strings.ToUpper(n)] = true
	}
	for k := range envMap(t, env) {
		if !allowed[strings.ToUpper(k)] {
			t.Errorf("unexpected variable %s", k)
		}
	}
}

func TestEnvRefusals(t *testing.T) {
	long := strings.Repeat("A", 65)
	cases := []struct {
		name string
		v    Var
	}{
		{"loader", Var{"LD_PRELOAD", "x"}},
		{"loader prefix", Var{"LD_LIBRARY_PATH", "x"}},
		{"dyld", Var{"DYLD_INSERT_LIBRARIES", "x"}},
		{"path", Var{"PATH", "x"}},
		{"tmpdir", Var{"TMPDIR", "x"}},
		{"temp", Var{"TEMP", "x"}},
		{"tmp", Var{"TMP", "x"}},
		{"lower", Var{"lower", "x"}},
		{"digit first", Var{"1A", "x"}},
		{"dash", Var{"A-B", "x"}},
		{"empty", Var{"", "x"}},
		{"too long", Var{long, "x"}},
		{"newline", Var{"A\n", "x"}},
		{"value too long", Var{"OK_NAME", strings.Repeat("v", MaxEnvValueLen+1)}},
		{"value NUL", Var{"OK_NAME", "a\x00b"}},
		// Code-loading variables (the lead's ruling, 2026-11-05).
		{"node", Var{"NODE_OPTIONS", "x"}},
		{"bash env", Var{"BASH_ENV", "x"}},
		{"sh env", Var{"ENV", "x"}},
		{"perl", Var{"PERL5OPT", "x"}},
		{"perl lib", Var{"PERL5LIB", "x"}},
		{"python startup", Var{"PYTHONSTARTUP", "x"}},
		{"python path", Var{"PYTHONPATH", "x"}},
		{"ruby", Var{"RUBYOPT", "x"}},
		{"java", Var{"JAVA_TOOL_OPTIONS", "x"}},
		{"java underscore", Var{"_JAVA_OPTIONS", "x"}},
		{"git ssh", Var{"GIT_SSH_COMMAND", "x"}},
		{"git exec", Var{"GIT_EXEC_PATH", "x"}},
		{"git config family", Var{"GIT_CONFIG_COUNT", "x"}},
		{"cor profiler family", Var{"COR_PROFILER_PATH", "x"}},
		{"coreclr family", Var{"CORECLR_ENABLE_PROFILING", "x"}},
		// Traffic elsewhere, another certificate, other code (owner
		// decisions, 2026-11-05).
		{"https proxy", Var{"HTTPS_PROXY", "x"}},
		{"all proxy", Var{"ALL_PROXY", "x"}},
		{"cert file", Var{"SSL_CERT_FILE", "x"}},
		{"node ca", Var{"NODE_EXTRA_CA_CERTS", "x"}},
		{"requests ca", Var{"REQUESTS_CA_BUNDLE", "x"}},
		{"go flags", Var{"GOFLAGS", "x"}},
		{"rustc wrapper", Var{"RUSTC_WRAPPER", "x"}},
		{"git config home", Var{"XDG_CONFIG_HOME", "x"}},
		{"dotnet family", Var{"DOTNET_STARTUP_HOOKS", "x"}},
		{"git family", Var{"GIT_PAGER", "x"}},
		{"askpass", Var{"SSH_ASKPASS", "x"}},
		{"pager", Var{"PAGER", "x"}},
		{"python home", Var{"PYTHONHOME", "x"}},
		{"node path", Var{"NODE_PATH", "x"}},
	}
	for _, n := range wantMinimal() {
		cases = append(cases, struct {
			name string
			v    Var
		}{"minimal " + n, Var{strings.ToUpper(n), "x"}})
	}
	if runtime.GOOS != "windows" {
		// Case-sensitive there: HOME is minimal, other spellings are
		// refused only by the name rule.
		cases = append(cases, struct {
			name string
			v    Var
		}{"minimal HOME", Var{"HOME", "x"}})
	}
	for _, c := range cases {
		for _, secret := range []bool{false, true} {
			if secret && (strings.HasPrefix(c.name, "value") || c.name == "empty") {
				continue // the secret's value is Start's to check; "" is no secret
			}
			spec := Spec{Tmp: t.TempDir()}
			if secret {
				spec.SecretName = c.v.Name
			} else {
				spec.Request = []Var{c.v}
			}
			_, err := Env(spec, mapLookup(nil))
			if !errors.Is(err, ErrBadRequest) || Code(err) != CodeBadRequest {
				t.Errorf("%s (secret=%v): err = %v, want bad_request", c.name, secret, err)
			}
		}
	}
	// Right at the limits.
	ok := Spec{Tmp: t.TempDir(), Listed: []string{strings.Repeat("A", 64)}, Request: []Var{{strings.Repeat("A", 64), strings.Repeat("v", MaxEnvValueLen)}}}
	if _, err := Env(ok, mapLookup(nil)); err != nil {
		t.Errorf("limits: %v", err)
	}
	many := Spec{Tmp: t.TempDir()}
	for i := 0; i <= MaxRequestEnv; i++ {
		many.Request = append(many.Request, Var{"V" + string(rune('A'+i%26)) + string(rune('A'+i/26)), "x"})
		many.Listed = append(many.Listed, many.Request[i].Name)
	}
	if _, err := Env(many, mapLookup(nil)); !errors.Is(err, ErrBadRequest) {
		t.Errorf("33 variables: %v", err)
	}
	many.Request = many.Request[:MaxRequestEnv]
	if _, err := Env(many, mapLookup(nil)); err != nil {
		t.Errorf("32 variables: %v", err)
	}
	// A bad --run-env name is refused as well.
	if _, err := Env(Spec{Tmp: t.TempDir(), RunEnv: []string{"LD_PRELOAD"}}, mapLookup(nil)); !errors.Is(err, ErrBadRequest) {
		t.Errorf("run-env LD_PRELOAD: %v", err)
	}
	// The operator may pass a name a request may not (owner decision,
	// 2026-11-05): --run-env gets the base rule only.
	env, err := Env(Spec{Tmp: t.TempDir(), RunEnv: []string{"HTTPS_PROXY"}}, mapLookup(map[string]string{"HTTPS_PROXY": "http://proxy"}))
	if err != nil || envMap(t, env)["HTTPS_PROXY"] != "http://proxy" {
		t.Errorf("run-env HTTPS_PROXY: %v %v", err, env)
	}
}

func TestEnvWindowsForbiddenIgnoresCase(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows names are case-insensitive")
	}
	// The name rule needs capitals, so the case-insensitive match shows
	// for names that differ from the minimal set only in case.
	for _, n := range []string{"SYSTEMROOT", "WINDIR", "APPDATA", "USERPROFILE", "TEMP", "TMP", "PATH", "PATHEXT"} {
		if ValidName(n) {
			t.Errorf("%s accepted", n)
		}
	}
	for _, n := range []string{"temp", "Temp", "path"} {
		if ValidName(n) {
			t.Errorf("%s accepted", n)
		}
	}
	if !ValidName("MY_VAR") {
		t.Error("MY_VAR refused")
	}
}

// Env applies the binding's allowlist itself: an unlisted name, or any
// name for an unbound item, is env_not_allowed, and a listed code-loading
// name bad_request.
func TestEnvAppliesTheAllowlist(t *testing.T) {
	for name, c := range map[string]struct {
		listed []string
		req    []Var
		want   error
	}{
		"listed":               {[]string{"REGION"}, []Var{{"REGION", "eu"}}, nil},
		"unlisted":             {[]string{"REGION"}, []Var{{"OTHER", "x"}}, ErrEnvNotAllowed},
		"unbound":              {nil, []Var{{"REGION", "eu"}}, ErrEnvNotAllowed},
		"listed, code-loading": {[]string{"OPENSSL_CONF"}, []Var{{"OPENSSL_CONF", "x"}}, ErrBadRequest},
	} {
		_, err := Env(Spec{Tmp: t.TempDir(), Listed: c.listed, Request: c.req}, mapLookup(nil))
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// The connector's additions to the code-loading names, refused even when
// listed; --run-env is not checked against them.
func TestAddedLoaderNames(t *testing.T) {
	names := []string{"OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES", "SSLKEYLOGFILE",
		"XDG_CONFIG_DIRS", "XDG_DATA_HOME", "XDG_DATA_DIRS", "ELECTRON_RUN_AS_NODE", "PYTHONWARNINGS",
		"LUA_INIT", "LUA_INIT_5_4", "VIMINIT", "EXINIT", "CLASSPATH", "NPM_CONFIG_PREFIX", "PIP_INDEX_URL",
		// Refused on every system (VAULT-MESSAGING 0.86.4).
		"__COMPAT_LAYER", "PROGRAMFILES", "COMMONPROGRAMFILES", "PROGRAMDATA"}
	for _, n := range names {
		if ValidName(n) {
			t.Errorf("%s allowed for a request", n)
		}
		if err := CheckEnvAllowed([]string{n}, []Var{{n, "x"}}); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s listed: %v", n, err)
		}
		if err := CheckRunEnv([]string{n}); err != nil {
			t.Errorf("--run-env %s: %v", n, err)
		}
	}
	for _, n := range []string{"LUA_INITX", "PIPE", "NPM_TOKEN"} {
		if !ValidName(n) {
			t.Errorf("%s refused", n)
		}
	}
}

// The request's env can't name a variable whose value is trusted: an
// operator's --run-env name or the secret's variable; nor can a --run-env
// name be the secret's. The secret's value is never in Env's result.
func TestEnvTrustedNamesNotShadowed(t *testing.T) {
	lookup := mapLookup(map[string]string{"OPERATOR": "from-operator"})
	for name, spec := range map[string]Spec{
		"request names --run-env":  {RunEnv: []string{"OPERATOR"}, Listed: []string{"OPERATOR"}, Request: []Var{{"OPERATOR", `x" & whoami & "`}}},
		"request names the secret": {SecretName: "THE_SECRET", Listed: []string{"THE_SECRET"}, Request: []Var{{"THE_SECRET", "x"}}},
		"--run-env is the secret":  {SecretName: "OPERATOR", RunEnv: []string{"OPERATOR"}},
	} {
		spec.Tmp = t.TempDir()
		if _, err := Env(spec, lookup); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	spec := Spec{Tmp: t.TempDir(), RunEnv: []string{"OPERATOR"}, SecretName: "THE_SECRET"}
	env, err := Env(spec, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := envMap(t, env)["THE_SECRET"]; ok {
		t.Error("the secret's variable is in Env's result")
	}
	if got := spec.TrustedNames(); !reflect.DeepEqual(got, []string{"OPERATOR", "THE_SECRET"}) {
		t.Errorf("TrustedNames = %q", got)
	}
}

func TestSubstituteSecretFile(t *testing.T) {
	in := []string{"prog", "--key={secret_file}", "{secret_file}", "{secret_file} ", "{SECRET_FILE}", "{secret_file}"}
	got := SubstituteSecretFile(in, "/p/s")
	want := []string{"prog", "--key={secret_file}", "/p/s", "{secret_file} ", "{SECRET_FILE}", "/p/s"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q want %q", got, want)
	}
	if in[2] != "{secret_file}" {
		t.Error("input modified")
	}
}

// systemDir is a directory the test's user can't change: what a good
// --run-path looks like.
func systemDir(t *testing.T) string {
	t.Helper()
	skipIfElevated(t)
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("SystemRoot"), "System32")
	}
	if os.Geteuid() == 0 {
		t.Skip("as root every directory is writable")
	}
	return "/usr/bin"
}

// Bad values are refused whatever the test's user may change, so these
// run everywhere, as an administrator or root too.
func TestCheckRunPathsRefusesBadValues(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	os.WriteFile(file, nil, 0o600)
	if _, err := CheckRunPaths(nil); err != nil {
		t.Errorf("none: %v", err)
	}
	bad := map[string][]string{
		"relative":    {"rel/dir"},
		"dot":         {"."},
		"missing":     {filepath.Join(dir, "nope")},
		"file":        {file},
		"empty":       {""},
		"separator":   {dir + string(os.PathListSeparator) + dir},
		"one bad two": {dir, "rel"},
	}
	for name, p := range bad {
		if _, err := CheckRunPaths(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	seventeen := make([]string, MaxRunPathDirs+1)
	for i := range seventeen {
		seventeen[i] = dir
	}
	if _, err := CheckRunPaths(seventeen); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("17: %v", err)
	}
}

func TestCheckRunPaths(t *testing.T) {
	good := systemDir(t)
	if _, err := CheckRunPaths([]string{good}); err != nil {
		t.Errorf("good: %v", err)
	}
	sixteen := make([]string, MaxRunPathDirs)
	for i := range sixteen {
		sixteen[i] = good
	}
	if _, err := CheckRunPaths(sixteen); err != nil {
		t.Errorf("16: %v", err)
	}
}

func TestCheckRunEnv(t *testing.T) {
	if err := CheckRunEnv([]string{"MY_VAR", "_X", "A1", "HTTPS_PROXY", "NODE_OPTIONS"}); err != nil {
		t.Errorf("good: %v", err)
	}
	for _, bad := range []string{"lower", "LD_PRELOAD", "PATH", "TMP", "TEMP", "TMPDIR", "1X", "A-B", "", "DYLD_X"} {
		if err := CheckRunEnv([]string{"OK", bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	names := make([]string, 0, 33)
	for i := 0; i < MaxRunEnvNames; i++ {
		names = append(names, "V"+string(rune('A'+i%26))+string(rune('A'+i/26)))
	}
	if err := CheckRunEnv(names); err != nil {
		t.Errorf("32: %v", err)
	}
	if err := CheckRunEnv(append(names, "EXTRA")); err == nil {
		t.Error("33 accepted")
	}
	sort.Strings(names)
}

// The separate-account mode's run variables: names as CheckRunEnv checks
// them, each once, and values bounded with no NUL. No error holds a value.
func TestCheckRunVars(t *testing.T) {
	const val = "value-not-for-errors"
	if err := CheckRunVars([]Var{{"NODE_ENV", "production"}, {"MY_VAR", ""}, {"LONG", strings.Repeat("v", MaxEnvValueLen)}}); err != nil {
		t.Errorf("good: %v", err)
	}
	dup := "MY_VAR"
	if runtime.GOOS == "windows" {
		dup = "my_var"
	}
	for name, vars := range map[string][]Var{
		"a refused name":     {{"LD_PRELOAD", val}},
		"PATH":               {{"PATH", val}},
		"named twice":        {{"MY_VAR", val}, {dup, val}},
		"a value too long":   {{"MY_VAR", val + strings.Repeat("v", MaxEnvValueLen)}},
		"a NUL in the value": {{"MY_VAR", val + string(rune(0))}},
	} {
		err := CheckRunVars(vars)
		if name == "named twice" && runtime.GOOS != "windows" {
			// Names differ in case: two variables on POSIX.
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), val) {
			t.Errorf("%s: the error shows the value: %v", name, err)
		}
	}
	many := make([]Var, MaxRunEnvNames+1)
	for i := range many {
		many[i] = Var{"V" + string(rune('A'+i%26)) + string(rune('A'+i/26)), "x"}
	}
	if err := CheckRunVars(many); err == nil {
		t.Error("33 accepted")
	}
}

// Owner decision 2026-11-05: a --run-path the connector's own user can
// change (the directory, or a parent) is refused, with the reason.
func TestCheckRunPathsRefusesWritable(t *testing.T) {
	_ = systemDir(t)   // skips as root
	own := t.TempDir() // the test user's own: writable
	_, err := CheckRunPaths([]string{own})
	if err == nil || !strings.Contains(err.Error(), "can be changed by this connector's user") {
		t.Fatalf("own directory: %v", err)
	}
	// A directory the user can't write, under one it can: the parent counts.
	sub := filepath.Join(own, "locked")
	if err := os.Mkdir(sub, 0o555); err != nil {
		t.Fatal(err)
	}
	// Owned by this user, so refused for itself even at 0555 (its owner
	// can chmod it).
	if runtime.GOOS != "windows" {
		_, err = CheckRunPaths([]string{sub})
		if err == nil || !strings.Contains(err.Error(), "can be changed") {
			t.Fatalf("own read-only directory: %v", err)
		}
	}
}

// The levels of unchangeable: a program's own folder gets the full rule
// (adding a file there is enough to refuse it), a --run-path's parent
// only the rule for folders above. The fake says a folder can be changed
// only under the full rule, as one that grants adding files alone does.
func TestUnchangeableLevels(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "tools")
	prog := filepath.Join(folder, "tool")
	old := writableAt
	writableAt = func(p string, parent bool) (bool, error) { return p == folder && !parent, nil }
	t.Cleanup(func() { writableAt = old })
	if err := programUnchangeable(prog); err == nil || !strings.Contains(err.Error(), "its folder") {
		t.Errorf("program in an add-file folder: %v", err)
	}
	if err := unchangeable(filepath.Join(folder, "sub"), 1); err != nil {
		t.Errorf("--run-path below that folder: %v", err)
	}
	if err := unchangeable(folder, 1); err == nil {
		t.Error("that folder as a --run-path accepted")
	}
}

// A request's or the secret's name is refused for every system's minimal
// names, on every system, as the vault does; an operator's --run-env name
// only for this system's (AGENT-PLAN §4.9).
func TestNameRuleAllSystems(t *testing.T) {
	for _, n := range []string{"HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
		"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATHEXT",
		"USERPROFILE", "USERNAME", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
		"PATH", "TMPDIR", "TEMP", "TMP"} {
		if ValidName(n) {
			t.Errorf("%s is allowed", n)
		}
		thisSystem := contains([]string{"PATH", "TMPDIR", "TEMP", "TMP"}, n)
		for _, m := range minimalNames {
			thisSystem = thisSystem || strings.EqualFold(m, n)
		}
		if err := CheckRunEnv([]string{n}); (err == nil) == thisSystem {
			t.Errorf("--run-env %s: %v (this system's: %v)", n, err, thisSystem)
		}
	}
	for _, n := range minimalNames {
		if !contains(allMinimalNames, strings.ToUpper(n)) {
			t.Errorf("this system's minimal name %s is not in allMinimalNames", n)
		}
	}
}
