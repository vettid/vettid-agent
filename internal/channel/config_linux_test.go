//go:build linux

package channel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodConfig = `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_path":["/opt/tools/bin"],"run_env":{"MY_TOKEN":"v1"},"no_tpm":true}`

// A folder of the test's own, owned by this user: the file's and folder's
// owner checks are made against this user's uid and gid, as a real start
// makes them against root's and the connector's.
func testWant() configWant {
	return configWant{fileUID: uint32(os.Getuid()), fileGID: uint32(os.Getgid()), dirUID: uint32(os.Getuid())}
}

func writeConfig(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "service.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigRead(t *testing.T) {
	c, err := readServiceConfigAt(writeConfig(t, goodConfig, 0o640), testWant())
	if err != nil {
		t.Fatal(err)
	}
	if c.MemberUID != 1001 || c.ConnectorUID != 990 || c.RunnerUIDs[0] != 991 || c.RunnerUIDs[1] != 992 ||
		c.RunPath[0] != "/opt/tools/bin" || c.RunEnv["MY_TOKEN"] != "v1" || !c.NoTPM || c.AccessMinutes != 60 {
		t.Errorf("read %+v", c)
	}
	// A stricter mode is fine: the service reads through its group only
	// if the file allows it, which is the installer's to give.
	if _, err := readServiceConfigAt(writeConfig(t, goodConfig, 0o440), testWant()); err != nil {
		t.Errorf("mode 0440: %v", err)
	}
}

func TestConfigRefusals(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		body string
		want func(*configWant)
		text string
	}{
		{name: "group-writable", mode: 0o660, body: goodConfig, text: "mode beyond 0640"},
		{name: "world-readable", mode: 0o644, body: goodConfig, text: "mode beyond 0640"},
		{name: "executable", mode: 0o740, body: goodConfig, text: "mode beyond 0640"},
		{name: "setgid", mode: os.ModeSetgid | 0o640, body: goodConfig, text: "mode beyond 0640"},
		{name: "another owner", mode: 0o640, body: goodConfig, want: func(w *configWant) { w.fileUID++ }, text: "not owned by root"},
		{name: "another group", mode: 0o640, body: goodConfig, want: func(w *configWant) { w.fileGID++ }, text: "not in the connector's group"},
		{name: "folder of another owner", mode: 0o640, body: goodConfig, want: func(w *configWant) { w.dirUID++ }, text: "is not owned by root"},
		{name: "unknown field", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"extra":1}`, text: "not valid configuration"},
		{name: "not JSON", mode: 0o640, body: `member=1`, text: "not valid configuration"},
		{name: "trailing data", mode: 0o640, body: goodConfig + `{}`, text: "not valid configuration"},
		{name: "trailing garbage", mode: 0o640, body: goodConfig + ` x`, text: "not valid configuration"},
		{name: "trailing comma", mode: 0o640, body: goodConfig + `,`, text: "not valid configuration"},
		{name: "trailing value", mode: 0o640, body: goodConfig + "\n1", text: "not valid configuration"},
		{name: "trailing NUL", mode: 0o640, body: goodConfig + "\x00", text: "not valid configuration"},
		{name: "path too long", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_path":["/` + strings.Repeat("a", 4096) + `"]}`, text: "run_path"},
		{name: "idle stop just under the floor", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"idle_stop_seconds":29}`, text: "idle_stop_seconds"},
		{name: "idle stop negative", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"idle_stop_seconds":-30}`, text: "idle_stop_seconds"},
		{name: "member root", mode: 0o640, body: `{"member_uid":0,"connector_uid":990,"runner_uids":[991,992]}`, text: "member_uid"},
		{name: "member nobody", mode: 0o640, body: `{"member_uid":65534,"connector_uid":990,"runner_uids":[991,992]}`, text: "member_uid"},
		{name: "connector root", mode: 0o640, body: `{"member_uid":1001,"connector_uid":0,"runner_uids":[991,992]}`, text: "connector_uid"},
		{name: "one runner", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991]}`, text: "runner_uids"},
		{name: "runner root", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,0]}`, text: "runner_uids"},
		{name: "key in another case", mode: 0o640, body: `{"Member_UID":1001,"connector_uid":990,"runner_uids":[991,992]}`, text: "not valid configuration"},
		{name: "repeated key", mode: 0o640, body: `{"member_uid":1001,"member_uid":1002,"connector_uid":990,"runner_uids":[991,992]}`, text: "not valid configuration"},
		{name: "repeated key, first root's", mode: 0o640, body: `{"member_uid":0,"member_uid":1001,"connector_uid":990,"runner_uids":[991,992]}`, text: "not valid configuration"},
		{name: "repeated run_env name", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_env":{"A":"1","A":"2"}}`, text: "not valid configuration"},
		{name: "run_env name not allowed", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_env":{"bad name":"1"}}`, text: "run_env"},
		{name: "run_env as a list", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_env":["LANG"]}`, text: "not valid configuration"},
		{name: "run_env value with NUL", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_env":{"A":"x\u0000y"}}`, text: "run_env"},
		{name: "run_env value too long", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_env":{"A":"` + strings.Repeat("x", 5000) + `"}}`, text: "run_env"},
		{name: "not an object", mode: 0o640, body: `[1]`, text: "not valid configuration"},
		{name: "relative run path", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_path":["bin"]}`, text: "run_path"},
		{name: "access minutes", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"access_minutes":2000}`, text: "access_minutes"},
		{name: "idle stop", mode: 0o640, body: `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"idle_stop_seconds":3}`, text: "idle_stop_seconds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := testWant()
			if tc.want != nil {
				tc.want(&w)
			}
			_, err := readServiceConfigAt(writeConfig(t, tc.body, tc.mode), w)
			if err == nil || !strings.Contains(err.Error(), tc.text) {
				t.Errorf("error %v, want one holding %q", err, tc.text)
			}
		})
	}
}

func TestConfigRefusesLinkFifoFolderAndGroupWritableFolder(t *testing.T) {
	p := writeConfig(t, goodConfig, 0o640)
	dir := filepath.Dir(p)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readServiceConfigAt(link, testWant()); err == nil {
		t.Error("a link was read")
	}
	if err := os.Mkdir(filepath.Join(dir, "d.json"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := readServiceConfigAt(filepath.Join(dir, "d.json"), testWant()); err == nil {
		t.Error("a folder was read")
	}
	if _, err := readServiceConfigAt(filepath.Join(dir, "missing.json"), testWant()); err == nil {
		t.Error("a missing file was read")
	}
	for _, mode := range []os.FileMode{0o775, 0o757} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		_, err := readServiceConfigAt(p, testWant())
		if err == nil || !strings.Contains(err.Error(), "can be changed by other accounts") {
			t.Errorf("a folder of mode %o: %v", mode, err)
		}
	}
	if _, err := readServiceConfigAt("relative.json", testWant()); err == nil {
		t.Error("a relative path was read")
	}
}

// The walk up to / needs every folder above to be root's; a folder of
// this user's is not.
func TestConfigWalkRefusesFoldersAboveThatAreNotRoots(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("as root every folder above is root's")
	}
	p := writeConfig(t, goodConfig, 0o640)
	w := testWant()
	w.walk = true
	_, err := readServiceConfigAt(p, w)
	if err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Errorf("a walk through this user's temporary folders: %v", err)
	}
}

func TestConfigPath(t *testing.T) {
	p, err := ConfigPath("work")
	if err != nil || p != "/etc/vettid-agent/work/service.json" {
		t.Errorf("%q %v", p, err)
	}
	for _, n := range []string{"", "../x", "A", "a/b", strings.Repeat("a", 33)} {
		if _, err := ConfigPath(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestCheckRootFolders(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("as root the folders above are root's")
	}
	if err := CheckRootFolders(t.TempDir()); err == nil {
		t.Error("a temporary folder of this user's passed")
	}
	if err := CheckRootFolders("/usr"); err != nil {
		t.Errorf("/usr: %v", err)
	}
}

// Trailing white space after the object is fine; the idle floor is 30.
func TestConfigTrailingSpaceAndIdleFloor(t *testing.T) {
	if _, err := readServiceConfigAt(writeConfig(t, goodConfig+" \n\t\r\n", 0o640), testWant()); err != nil {
		t.Errorf("trailing white space: %v", err)
	}
	c, err := readServiceConfigAt(writeConfig(t, `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"idle_stop_seconds":30}`, 0o640), testWant())
	if err != nil || c.IdleStopSeconds != 30 {
		t.Errorf("idle_stop_seconds 30: %+v %v", c, err)
	}
}

// maximalConfig is the largest valid configuration text: 32 run_env names
// of 64 bytes, each value 4,096 bytes escaped as \u0001 (six bytes for
// one), and 16 run_path entries of 4,096 bytes each, every byte but the
// first escaped as \u0061.
func maximalConfig() string {
	var b strings.Builder
	b.WriteString(`{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"idle_stop_seconds":86400,"access_minutes":1440,"no_tpm":true,"run_path":[`)
	for i := 0; i < 16; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"/` + strings.Repeat(`\u0061`, 4095) + `"`)
	}
	b.WriteString(`],"run_env":{`)
	for i := 0; i < 32; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		name := fmt.Sprintf("V%02d", i)
		name += strings.Repeat("A", 64-len(name))
		b.WriteString(`"` + name + `":"` + strings.Repeat(`\u0001`, 4096) + `"`)
	}
	b.WriteString(`}}`)
	return b.String()
}

// The cap holds the largest valid file, and a byte more is refused.
func TestConfigSizeCap(t *testing.T) {
	max := maximalConfig()
	if len(max) > maxConfig {
		t.Fatalf("the largest valid configuration is %d bytes, the cap %d", len(max), maxConfig)
	}
	c, err := readServiceConfigAt(writeConfig(t, max, 0o640), testWant())
	if err != nil {
		t.Fatalf("the largest valid configuration: %v", err)
	}
	if len(c.RunEnv) != 32 || len(c.RunPath) != 16 || len(c.RunEnv["V00"+strings.Repeat("A", 61)]) != 4096 {
		t.Errorf("read %d names, %d paths", len(c.RunEnv), len(c.RunPath))
	}
	// Padded with white space to exactly the cap: accepted. One byte more:
	// refused as too large.
	at := max + strings.Repeat(" ", maxConfig-len(max))
	if len(at) != maxConfig {
		t.Fatalf("padded to %d", len(at))
	}
	if _, err := readServiceConfigAt(writeConfig(t, at, 0o640), testWant()); err != nil {
		t.Errorf("a file of exactly the cap: %v", err)
	}
	_, err = readServiceConfigAt(writeConfig(t, at+" ", 0o640), testWant())
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("one byte over the cap: %v", err)
	}
}

func TestDecodeServiceConfigIsTheServicesOwnParse(t *testing.T) {
	c, err := DecodeServiceConfig([]byte(goodConfig))
	if err != nil || c.MemberUID != 1001 || c.ConnectorUID != 990 || c.RunEnv["MY_TOKEN"] != "v1" {
		t.Fatalf("%+v %v", c, err)
	}
	for name, body := range map[string]string{
		"unknown key":  `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"extra":1}`,
		"repeated key": `{"member_uid":1001,"member_uid":1002,"connector_uid":990,"runner_uids":[991,992]}`,
		"root member":  `{"member_uid":0,"connector_uid":990,"runner_uids":[991,992]}`,
		"trailing":     `{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992]} {}`,
		"not json":     `nope`,
	} {
		if _, err := DecodeServiceConfig([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A file that is valid but past the bound (white space after the object).
	big := []byte(goodConfig + strings.Repeat(" ", maxConfig))
	if _, err := DecodeServiceConfig(big); err == nil {
		t.Error("a file past the bound was accepted")
	}
	if _, err := DecodeServiceConfig(big[:maxConfig]); err != nil {
		t.Errorf("a file at the bound: %v", err)
	}
	// A refusal names no value.
	_, err = DecodeServiceConfig([]byte(`{"member_uid":1001,"connector_uid":990,"runner_uids":[991,992],"run_env":{"A":"secret-value\u0000"}}`))
	if err == nil || strings.Contains(err.Error(), "secret-value") {
		t.Errorf("refusal %v", err)
	}
}
