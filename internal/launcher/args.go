package launcher

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Config is the launcher's command line, which the service builds.
type Config struct {
	// ReportPipe is the report pipe's name (§3 (f)).
	ReportPipe string
	// ServiceSID is the service's SID, named in the program's lists.
	ServiceSID string
	// Cwd is the run's working folder, as given (cleaned, not resolved).
	Cwd string
	// ReadOnly asks for the read-only check on Cwd (AGENT-PLAN §4.9).
	ReadOnly bool
	// Program is the program image's full path; CmdLine is its full
	// command line, as the service composed it.
	Program string
	CmdLine string
	// SecretPipe is the secret pipe's name, for an env secret (EnvName)
	// or the runner-owned key file (KeyPath); exactly one of the two is
	// set with it, and neither without it.
	SecretPipe string
	EnvName    string
	KeyPath    string
}

// pipeName is a per-run pipe's name: a fixed prefix and at least 48 bits
// of random hex (chosen: 16 to 64 digits).
var pipeName = regexp.MustCompile(`^\\\\\.\\pipe\\vettid-run-[0-9a-f]{16,64}$`)

// envName is an environment variable's name the launcher sets.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// absWindows is a drive-absolute Windows path (no \\?\, UNC or device
// path: run folders and programs are on local NTFS).
var absWindows = regexp.MustCompile(`^[A-Za-z]:\\`)

// ErrUsage is returned for a command line the launcher refuses.
var ErrUsage = errors.New("launcher: bad command line")

// ParseArgs reads the launcher's command line (without the program
// name). Every value is checked; anything else is refused.
func ParseArgs(args []string) (*Config, error) {
	var c Config
	fs := flag.NewFlagSet("vettid-agent-launcher", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&c.ReportPipe, "report", "", "")
	fs.StringVar(&c.ServiceSID, "service", "", "")
	fs.StringVar(&c.Cwd, "cwd", "", "")
	fs.BoolVar(&c.ReadOnly, "readonly", false, "")
	fs.StringVar(&c.Program, "program", "", "")
	fs.StringVar(&c.CmdLine, "cmdline", "", "")
	fs.StringVar(&c.SecretPipe, "secret", "", "")
	fs.StringVar(&c.EnvName, "env", "", "")
	fs.StringVar(&c.KeyPath, "key", "", "")
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("%w: unexpected arguments", ErrUsage)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	return &c, nil
}

func (c *Config) check() error {
	if !pipeName.MatchString(c.ReportPipe) {
		return errors.New("-report is not a run pipe name")
	}
	if !ValidSID(c.ServiceSID) {
		return errors.New("-service is not a SID")
	}
	if !absPath(c.Cwd) {
		return errors.New("-cwd is not an absolute path")
	}
	if !absPath(c.Program) {
		return errors.New("-program is not an absolute path")
	}
	if c.CmdLine == "" || strings.ContainsRune(c.CmdLine, 0) {
		return errors.New("-cmdline is empty or holds a NUL")
	}
	switch {
	case c.SecretPipe == "":
		if c.EnvName != "" || c.KeyPath != "" {
			return errors.New("-env or -key without -secret")
		}
	case !pipeName.MatchString(c.SecretPipe) || c.SecretPipe == c.ReportPipe:
		return errors.New("-secret is not a second run pipe name")
	case (c.EnvName == "") == (c.KeyPath == ""):
		return errors.New("-secret needs exactly one of -env and -key")
	case c.EnvName != "" && !envName.MatchString(c.EnvName):
		return errors.New("-env is not a variable name")
	case c.KeyPath != "" && !absPath(c.KeyPath):
		return errors.New("-key is not an absolute path")
	}
	return nil
}

// absPath reports whether p is a drive-absolute path with no NUL, no
// forward slash and no "." or ".." element.
func absPath(p string) bool {
	if !absWindows.MatchString(p) || strings.ContainsAny(p, "/\x00") {
		return false
	}
	for _, e := range strings.Split(p[3:], `\`) {
		if e == "." || e == ".." {
			return false
		}
	}
	return true
}
