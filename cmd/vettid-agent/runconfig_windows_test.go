//go:build windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/mcp"
	runs "github.com/vettid/vettid-agent/internal/run"
)

const settingVal = "setting-never-shown"

// passRunPaths makes checkRunPaths pass any folder that exists, as the
// run path's own rules would pass an administrator-only one.
func passRunPaths(t *testing.T) {
	t.Helper()
	old := checkRunPaths
	t.Cleanup(func() { checkRunPaths = old })
	checkRunPaths = func(paths []string) ([]string, error) {
		for _, p := range paths {
			if _, err := os.Stat(p); err != nil || !filepath.IsAbs(p) {
				return old(paths)
			}
		}
		return paths, nil
	}
}

// The service's check of its run configuration: the run path by
// run.CheckRunPaths, the variables by run.CheckRunVars and never one the
// service sets itself. Its errors name, never show a value.
func TestCheckRunSettings(t *testing.T) {
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	sys32 := filepath.Join(win, "System32")
	passRunPaths(t)
	set, err := checkRunSettings(channel.RunConfig{RunPath: []string{sys32}, RunEnv: []channel.RunVar{{Name: "NODE_ENV", Value: settingVal}}})
	if err != nil || len(set.path) != 1 || !strings.EqualFold(set.path[0], sys32) || len(set.vars) != 1 || set.vars[0] != (runs.Var{Name: "NODE_ENV", Value: settingVal}) {
		t.Fatalf("%v, %v", set.path, err)
	}
	if set, err := checkRunSettings(channel.RunConfig{}); err != nil || len(set.path)+len(set.vars) != 0 {
		t.Fatalf("none: %v", err)
	}
	for name, c := range map[string]channel.RunConfig{
		"a relative run path":  {RunPath: []string{"tools"}},
		"a missing run path":   {RunPath: []string{filepath.Join(t.TempDir(), "none")}},
		"a refused name":       {RunEnv: []channel.RunVar{{Name: "LD_PRELOAD", Value: settingVal}}},
		"HOME, the service's":  {RunEnv: []channel.RunVar{{Name: "HOME", Value: settingVal}}},
		"home, any case":       {RunEnv: []channel.RunVar{{Name: "Home", Value: settingVal}}},
		"named twice":          {RunEnv: []channel.RunVar{{Name: "A", Value: settingVal}, {Name: "a", Value: settingVal}}},
		"a NUL in a value":     {RunEnv: []channel.RunVar{{Name: "A", Value: settingVal + string(rune(0))}}},
		"a value too long":     {RunEnv: []channel.RunVar{{Name: "A", Value: settingVal + strings.Repeat("v", runs.MaxEnvValueLen)}}},
		"APPDATA, the account": {RunEnv: []channel.RunVar{{Name: "APPDATA", Value: settingVal}}},
	} {
		_, err := checkRunSettings(c)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), settingVal) {
			t.Errorf("%s: the error shows the value: %v", name, err)
		}
	}
}

// Each name serviceRunEnv sets is one checkRunSettings refuses as a run
// variable, so a run variable never stands beside the service's own.
func TestServiceEnvNamesMatchTheEnv(t *testing.T) {
	env := serviceRunEnv(func(n string) string { return "F" }, "W", "D", runSettings{})
	var names []string
	for _, kv := range env {
		n, _, _ := strings.Cut(kv, "=")
		names = append(names, n)
	}
	slices.Sort(names)
	want := slices.Clone(serviceEnvNames)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("set %v, listed %v", names, want)
	}
}

// A run's environment: the service's own variables, PATH as the fixed
// search path then the run path, then the run variables, and nothing else.
func TestServiceRunEnv(t *testing.T) {
	folder := func(n string) string { return "slot/" + n }
	set := runSettings{path: []string{"P1", "P2"}, vars: []runs.Var{{Name: "NODE_ENV", Value: settingVal}, {Name: "B", Value: ""}}}
	env := serviceRunEnv(folder, "W", "D:", set)
	want := []string{
		"SystemRoot=W", "windir=W", "SystemDrive=D:",
		"PATH=" + runs.SearchPath([]string{"P1", "P2"}),
		"USERPROFILE=slot/home", "HOME=slot/home", "TEMP=slot/tmp", "TMP=slot/tmp",
		"APPDATA=slot/appdata", "LOCALAPPDATA=slot/localappdata",
		"NODE_ENV=" + settingVal, "B=",
	}
	if len(env) != len(want) {
		t.Fatalf("got %d variables, want %d: %v", len(env), len(want), env)
	}
	for i := range want {
		if !strings.EqualFold(env[i], want[i]) {
			t.Errorf("%d: %q, want %q", i, env[i], want[i])
		}
	}
	fixed := runs.FixedPath()
	if len(fixed) == 0 || !strings.HasPrefix(env[3], "PATH="+fixed[0]) || !strings.HasSuffix(env[3], "P1;P2") {
		t.Errorf("PATH %q, the fixed path %v", env[3], fixed)
	}
}

func TestRunEnvFlag(t *testing.T) {
	var f runEnvFlag
	for _, s := range []string{"NODE_ENV=" + settingVal, "EQ=a=b", "EMPTY="} {
		if err := f.Set(s); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
	}
	vars, err := f.get()
	if err != nil || len(vars) != 3 || vars[0].Value != settingVal || vars[1] != (channel.RunVar{Name: "EQ", Value: "a=b"}) || vars[2].Value != "" {
		t.Fatalf("%v, %v", f.String(), err)
	}
	if s := f.String(); s != "NODE_ENV,EQ,EMPTY" {
		t.Errorf("String %q", s)
	}
	// Set never fails, so the flag package can't print the text given; a
	// form not NAME=VALUE is refused after, by a fixed text.
	for _, bad := range []string{"NODE_ENV" + settingVal, "=" + settingVal, ""} {
		var g runEnvFlag
		if err := g.Set(bad); err != nil {
			t.Errorf("%q: Set failed: %v", bad, err)
		}
		if _, err := g.get(); !errors.Is(err, errRunEnvForm) || strings.Contains(err.Error(), settingVal) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// install --run-path and --run-env: checked before anything is done,
// handed to the install, and said back by name only. Upgrade and repair
// don't take them yet.
func TestInstallRunFlags(t *testing.T) {
	win, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	old := useServiceRules
	t.Cleanup(func() { useServiceRules = old })
	rules := false
	useServiceRules = func() { rules = true }
	passRunPaths(t)

	f := withFakeInstall(t, "")
	var out, errOut bytes.Buffer
	args := []string{"install", "--name", "work", "--member", "bob", "--yes", "--run-path", win, "--run-env", "NODE_ENV=" + settingVal, "--run-env", "B=x"}
	if rc := run(args, &out, &errOut); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errOut.String())
	}
	if !rules {
		t.Error("the run path was checked without the separate-account rules")
	}
	if len(f.ran) != 1 || len(f.ran[0].Run.RunPath) != 1 || f.ran[0].Run.RunPath[0] != win || len(f.ran[0].Run.RunEnv) != 2 || f.ran[0].Run.RunEnv[0].Value != settingVal {
		t.Fatalf("installed with %v", f.ran)
	}
	if !strings.Contains(out.String(), "the run variables NODE_ENV, B (values not shown)") || !strings.Contains(out.String(), "the run path "+win) ||
		strings.Contains(out.String()+errOut.String(), settingVal) {
		t.Errorf("stdout %q", out.String())
	}

	for name, c := range map[string]struct {
		args []string
		err  string
	}{
		"not NAME=VALUE":        {[]string{"--name", "work", "--member", "bob", "--run-env", settingVal}, "NAME=VALUE"},
		"a name the service's":  {[]string{"--name", "work", "--member", "bob", "--run-env", "HOME=" + settingVal}, "HOME"},
		"a relative run path":   {[]string{"--name", "work", "--member", "bob", "--run-path", "tools"}, "--run-path"},
		"with --upgrade":        {[]string{"--upgrade", "--name", "work", "--run-path", win}, "Usage:"},
		"with --repair":         {[]string{"--repair", "--name", "work", "--run-env", "A=b"}, "Usage:"},
		"--run-env on --repair": {[]string{"--repair", "--name", "work", "--run-env", "A=" + settingVal}, "Usage:"},
	} {
		f := withFakeInstall(t, "")
		var out, errOut bytes.Buffer
		rc := run(append([]string{"install"}, c.args...), &out, &errOut)
		if rc != 2 || len(f.ran) != 0 || !strings.Contains(errOut.String(), c.err) || strings.Contains(out.String()+errOut.String(), settingVal) {
			t.Errorf("%s: exit %d, ran %d\nstdout %q\nstderr %q", name, rc, len(f.ran), out.String(), errOut.String())
		}
	}
}

// Without a run flag, install writes an empty run configuration and says so.
func TestInstallNoRunFlags(t *testing.T) {
	f := withFakeInstall(t, "")
	var out, errOut bytes.Buffer
	if rc := run([]string{"install", "--name", "work", "--member", "bob", "--yes"}, &out, &errOut); rc != 0 {
		t.Fatalf("exit %d: %s", rc, errOut.String())
	}
	if len(f.ran) != 1 || len(f.ran[0].Run.RunPath)+len(f.ran[0].Run.RunEnv) != 0 {
		t.Fatalf("installed with %v", f.ran)
	}
	if !strings.Contains(out.String(), "no run path folders, and no run variables.") {
		t.Errorf("stdout %q", out.String())
	}
}

// Status names the run path's folders and the variables, never a value.
func TestRunSettingsStatusLine(t *testing.T) {
	if s := (runSettings{}).statusLine(); s != "Run path: none. Run variables: none." {
		t.Errorf("none: %q", s)
	}
	s := runSettings{path: []string{"P1", "P2"}, vars: []runs.Var{{Name: "NODE_ENV", Value: settingVal}, {Name: "B", Value: "x"}}}.statusLine()
	if s != "Run path: P1, P2. Run variables: NODE_ENV, B (values not shown)." {
		t.Errorf("%q", s)
	}
}

// The service refuses to start on a refused run configuration, with the
// code of the part refused (the file, a run path folder, a variable) and
// a class for the log; the stub's text for each code says what an
// administrator can do now, and none sends them to a command that
// refuses it.
func TestLoadRunSettings(t *testing.T) {
	oldRead, oldPaths := readRunConfig, checkRunPaths
	t.Cleanup(func() { readRunConfig, checkRunPaths = oldRead, oldPaths })
	for _, c := range []struct {
		name  string
		read  func(string) (channel.RunConfig, error)
		paths func([]string) ([]string, error)
		class string
		code  uint32
	}{
		{name: "the file", read: func(string) (channel.RunConfig, error) { return channel.RunConfig{}, channel.ErrRunConfig },
			class: "run_config_file", code: codeRunConfig},
		{name: "a folder", read: func(string) (channel.RunConfig, error) {
			return channel.RunConfig{RunPath: []string{"C:/tools"}, Found: true}, nil
		}, paths: func([]string) ([]string, error) { return nil, errors.New("--run-path: can be changed") },
			class: "run_path", code: codeRunPath},
		{name: "a variable the service sets", read: func(string) (channel.RunConfig, error) {
			return channel.RunConfig{RunEnv: []channel.RunVar{{Name: "TEMP", Value: settingVal}}, Found: true}, nil
		}, class: "run_env", code: codeRunEnv},
		{name: "a refused name", read: func(string) (channel.RunConfig, error) {
			return channel.RunConfig{RunEnv: []channel.RunVar{{Name: "LD_PRELOAD", Value: settingVal}}, Found: true}, nil
		}, class: "run_env", code: codeRunEnv},
	} {
		readRunConfig, checkRunPaths = c.read, oldPaths
		if c.paths != nil {
			checkRunPaths = c.paths
		}
		_, err := loadRunSettings("work")
		var rce *runConfigError
		if !errors.As(err, &rce) || rce.class != c.class || rce.code != c.code || strings.Contains(err.Error(), settingVal) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for _, code := range []uint32{codeRunConfig, codeRunPath, codeRunEnv} {
		s := serviceRefusalText(code)
		if strings.HasPrefix(s, "code ") || strings.Contains(s, "install --upgrade") || !strings.Contains(s, "An administrator") {
			t.Errorf("code %d: %q", code, s)
		}
		// The member's answer for these codes doesn't send them to start
		// the service or to an upgrade, which don't help.
		e := noService(fmt.Errorf("dial: %w", &serviceRefusedError{code: code}))
		if e.Text != mcp.TextRunSettingsRefused || strings.Contains(e.Text, "install --upgrade") || e.Code != mcp.CodeServiceNotRunning {
			t.Errorf("code %d: the answer %+v", code, e)
		}
	}
	if e := noService(&serviceRefusedError{code: 110}); e.Text != mcp.TextNoServiceWindows {
		t.Errorf("code 110: the answer %+v", e)
	}
	if e := noService(errors.New("no channel")); e.Text != mcp.TextNoServiceWindows {
		t.Errorf("no channel: the answer %+v", e)
	}
}

// Status shows the run configuration's line to an elevated administrator
// only: the member's agent is not told the run path or the names.
func TestStatusRunLineAdminOnly(t *testing.T) {
	h := &serviceHost{
		SlotLines: func() []string { return []string{"Run slot 1: free."} },
		RunLine:   runSettings{path: []string{"C:/tools"}, vars: []runs.Var{{Name: "NODE_ENV", Value: settingVal}}}.statusLine,
	}
	var member, admin bytes.Buffer
	h.writeSlots(&member, false)
	h.writeSlots(&admin, true)
	if member.String() != "Run slot 1: free.\n" {
		t.Errorf("to the member: %q", member.String())
	}
	if !strings.Contains(admin.String(), "Run path: C:/tools. Run variables: NODE_ENV (values not shown).") || strings.Contains(admin.String(), settingVal) {
		t.Errorf("to an administrator: %q", admin.String())
	}
}
