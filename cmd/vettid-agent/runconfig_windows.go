//go:build windows

package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/vettid/vettid-agent/internal/channel"
	runs "github.com/vettid/vettid-agent/internal/run"
	"github.com/vettid/vettid-agent/internal/runfolders"
)

// runSettings are what the operator's run configuration gives every run
// of the service (AGENT-PLAN §4.9, "The operator's flags";
// AGENT-SEPARATE-ACCOUNT §3): the run path's folders, links resolved, and
// the run variables with their values. They are checked once, at the
// service's start (checkRunSettings), and not changed after.
type runSettings struct {
	path []string
	vars []runs.Var
}

// readRunConfig is channel.ReadRunConfig and checkRunPaths
// run.CheckRunPaths, replaced by tests: the folder rules are run's own
// tests' (an elevated test process could change any folder, without the
// separate-account rules, which a test can't turn off again).
var (
	readRunConfig = channel.ReadRunConfig
	checkRunPaths = runs.CheckRunPaths
)

// runConfigError is a refused run configuration: which part (class, for
// the log, and the service's exit code), and why (err, which names a file,
// a folder or a variable, never a value, and is not logged: the system
// log holds codes only).
type runConfigError struct {
	class string
	code  uint32
	err   error
}

func (e *runConfigError) Error() string { return e.err.Error() }
func (e *runConfigError) Unwrap() error { return e.err }

// runFileRefused, runPathRefused and runVarRefused are the parts a run
// configuration is refused for: the file, a run path folder, a variable.
func runFileRefused(err error) error { return &runConfigError{"run_config_file", codeRunConfig, err} }
func runPathRefused(err error) error { return &runConfigError{"run_path", codeRunPath, err} }
func runVarRefused(err error) error  { return &runConfigError{"run_env", codeRunEnv, err} }

// loadRunSettings reads and checks pairing n's run configuration. Its
// error, a *runConfigError, refuses the service's start: the spec has the
// connector refuse to start on a bad value.
func loadRunSettings(n string) (runSettings, error) {
	c, err := readRunConfig(n)
	if err != nil {
		return runSettings{}, runFileRefused(err)
	}
	return checkRunSettings(c)
}

// checkRunSettings checks c by the separate-account rules, which the
// service set before (useServiceRules): each run path folder must be one
// only an administrator can change, up to its drive (run.CheckRunPaths),
// and each variable is checked as run.CheckRunVars checks it and may not
// be one the service sets itself (serviceEnvNames).
func checkRunSettings(c channel.RunConfig) (runSettings, error) {
	path, err := checkRunPaths(c.RunPath)
	if err != nil {
		return runSettings{}, runPathRefused(err)
	}
	vars := make([]runs.Var, len(c.RunEnv))
	for i, v := range c.RunEnv {
		vars[i] = runs.Var{Name: v.Name, Value: v.Value}
	}
	if err := runs.CheckRunVars(vars); err != nil {
		return runSettings{}, runVarRefused(err)
	}
	for _, v := range vars {
		for _, n := range serviceEnvNames {
			if strings.EqualFold(v.Name, n) {
				return runSettings{}, runVarRefused(fmt.Errorf("--run-env %s: the service sets it itself", v.Name))
			}
		}
	}
	return runSettings{path: path, vars: vars}, nil
}

// serviceEnvNames are the variables serviceRunEnv sets itself.
var serviceEnvNames = []string{
	"SystemRoot", "windir", "SystemDrive", "PATH",
	"USERPROFILE", "HOME", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA",
}

// serviceRunEnv is a run's environment: the Windows folder and its drive
// (sysRoot, sysDrive), PATH as the fixed search path then the run path's
// folders, the run account's folders (folder gives each one's path, as
// runfolders.Run.Path), then the run variables.
// Nothing comes from the service's own environment but sysRoot and
// sysDrive, which the caller reads.
func serviceRunEnv(folder func(string) string, sysRoot, sysDrive string, set runSettings) []string {
	env := []string{
		"SystemRoot=" + sysRoot, "windir=" + sysRoot, "SystemDrive=" + sysDrive,
		"PATH=" + runs.SearchPath(set.path),
		"USERPROFILE=" + folder(runfolders.Home), "HOME=" + folder(runfolders.Home),
		"TEMP=" + folder(runfolders.Tmp), "TMP=" + folder(runfolders.Tmp),
		"APPDATA=" + folder(runfolders.AppData), "LOCALAPPDATA=" + folder(runfolders.LocalAppData),
	}
	for _, v := range set.vars {
		env = append(env, v.Name+"="+v.Value)
	}
	return env
}

// runVarNames returns the run variables' names, for the log.
func runVarNames(vars []runs.Var) []string {
	out := make([]string, len(vars))
	for i, v := range vars {
		out[i] = v.Name
	}
	return out
}

// runPathFlag is install's --run-path, repeated.
type runPathFlag []string

func (f *runPathFlag) String() string { return strings.Join(*f, ";") }

func (f *runPathFlag) Set(s string) error {
	*f = append(*f, s)
	return nil
}

// runEnvFlag is install's --run-env NAME=VALUE, repeated. Its String
// gives the names alone. Set never fails: the flag package would print
// the text given with its error, value and all; one not of the form is
// recorded (badForm) and refused after parsing (errRunEnvForm).
type runEnvFlag struct {
	vars    []channel.RunVar
	badForm bool
}

// errRunEnvForm is a --run-env not of the form NAME=VALUE.
var errRunEnvForm = errors.New("--run-env: give each as NAME=VALUE, with a name")

func (f *runEnvFlag) String() string {
	names := make([]string, len(f.vars))
	for i, v := range f.vars {
		names[i] = v.Name
	}
	return strings.Join(names, ",")
}

func (f *runEnvFlag) Set(s string) error {
	n, v, ok := strings.Cut(s, "=")
	if !ok || n == "" {
		f.badForm = true
		return nil
	}
	f.vars = append(f.vars, channel.RunVar{Name: n, Value: v})
	return nil
}

// get returns the variables, or errRunEnvForm.
func (f *runEnvFlag) get() ([]channel.RunVar, error) {
	if f.badForm {
		return nil, errRunEnvForm
	}
	return f.vars, nil
}

// runConfigLine says what install wrote to the run configuration at
// path: the folders, and the variables by name only.
func runConfigLine(path string, c channel.RunConfig) string {
	paths, vars := "no run path folders", "no run variables"
	if len(c.RunPath) > 0 {
		paths = "the run path " + strings.Join(c.RunPath, ", ")
	}
	if len(c.RunEnv) > 0 {
		vars = "the run variables " + strings.Join(c.Names(), ", ") + " (values not shown)"
	}
	return fmt.Sprintf("Wrote the run configuration %s: %s, and %s.", path, paths, vars)
}

// statusLine is what status says of the run configuration: the run
// path's folders and the variables' names, never a value.
func (s runSettings) statusLine() string {
	paths, vars := "none", "none"
	if len(s.path) > 0 {
		paths = strings.Join(s.path, ", ")
	}
	if len(s.vars) > 0 {
		vars = strings.Join(runVarNames(s.vars), ", ") + " (values not shown)"
	}
	return "Run path: " + paths + ". Run variables: " + vars + "."
}
