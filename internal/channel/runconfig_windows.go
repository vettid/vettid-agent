//go:build windows

package channel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// RunConfigPath is pairing n's run configuration, beside its
// configuration file: %ProgramData%/VettID/agent/<n>.run.json. It holds
// the operator's run path and run variables (AGENT-PLAN §4.9, "The
// operator's flags"; AGENT-SEPARATE-ACCOUNT §3): only an administrator
// can change it, and only the service reads it, so the member's agent
// sees neither (a file of its own: chosen; not in the spec).
func RunConfigPath(n string) (string, error) {
	p, err := ConfigPath(n)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(p, ".json") + ".run.json", nil
}

// RunConfig is what the run configuration says: the folders a bare
// program name is also looked up in, after the fixed search path, and the
// variables every run is given. ReadRunConfig only reads it: the service
// checks it (run.CheckRunPaths, run.CheckRunVars) before it is used.
type RunConfig struct {
	RunPath []string `json:"run_path,omitempty"`
	RunEnv  []RunVar `json:"run_env,omitempty"`
}

// RunVar is one run variable. Its value is a setting, not a secret
// (secrets come from the vault), but it is still never shown: printed or
// logged, a RunVar is its name alone.
type RunVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Format prints the name alone, for every verb.
func (v RunVar) Format(f fmt.State, _ rune) { fmt.Fprint(f, v.Name) }

// LogValue logs the name alone.
func (v RunVar) LogValue() slog.Value { return slog.StringValue(v.Name) }

// Names returns the run variables' names, in order.
func (c RunConfig) Names() []string {
	out := make([]string, len(c.RunEnv))
	for i, v := range c.RunEnv {
		out[i] = v.Name
	}
	return out
}

// ErrRunConfig is a run configuration that is there but is not one
// the service uses. A missing file is not one: it is no run path and no
// run variables, as an install from before the file.
var ErrRunConfig = errors.New("the run configuration is refused")

// ReadRunConfig reads pairing n's run configuration as readAdminFile
// reads a file: not through a link, and only if no one but an
// administrator can change it. A field it does not know is refused, so
// a mistyped name is not quietly ignored. Its errors never hold a value.
func ReadRunConfig(n string) (RunConfig, error) {
	path, err := RunConfigPath(n)
	if err != nil {
		return RunConfig{}, err
	}
	return readRunConfigAt(path)
}

func readRunConfigAt(path string) (RunConfig, error) {
	b, err := readAdminFile(path)
	if errors.Is(err, errFileMissing) {
		return RunConfig{}, nil
	}
	if err != nil {
		return RunConfig{}, fmt.Errorf("%w: %s %v", ErrRunConfig, path, err)
	}
	return parseRunConfig(b, path)
}

// parseRunConfig decodes b. A decoding error can quote what it read, so
// it is replaced by a fixed text.
func parseRunConfig(b []byte, path string) (RunConfig, error) {
	var c RunConfig
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil || d.More() {
		return RunConfig{}, fmt.Errorf("%w: %s is not valid JSON of its form", ErrRunConfig, path)
	}
	return c, nil
}

// MarshalRunConfig is the file's content for c.
func MarshalRunConfig(c RunConfig) ([]byte, error) {
	return json.Marshal(c)
}
