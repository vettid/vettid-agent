//go:build linux

package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/protect"
	"github.com/vettid/vettid-agent/internal/syscred"
)

func fail1(text string) string { return "vettid-agent install: " + text + "\n" }

// The member account: uid 0, uid 65534, a name on two lines, a uid with two
// names are refused, each with its own text; system accounts stay allowed.
func TestMemberAccount(t *testing.T) {
	cases := []struct {
		name   string
		passwd string
		member string
		want   string // "" passes
	}{
		{"root", goodPasswd, "root",
			"root is the administrator account (uid 0), and the connector in its own account can't protect anything from the administrator. Choose the account the agent runs in, which is not an administrator's. Nothing was installed."},
		{"nobody", goodPasswd + "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n", "nobody",
			"nobody is the account for nobody (uid 65534), which many programs share, so the connector can't use it as the member. Choose the account the agent runs in. Nothing was installed."},
		{"uid 4294967295", goodPasswd + "nouid:x:4294967295:4294967295::/nonexistent:/usr/sbin/nologin\n", "nouid",
			"nouid has the uid 4294967295, which the system takes to mean no uid at all, so the connector can't use it as the member. Choose the account the agent runs in. Nothing was installed."},
		{"a name on two lines", goodPasswd + "alice:x:1001:1001::/home/a2:/bin/sh\n", "alice",
			"alice is on more than one line of /etc/passwd, so the connector can't tell which account it is. Nothing was installed."},
		{"a uid with two names", goodPasswd + "alias:x:1000:1000::/home/alice:/bin/sh\n", "alice",
			"alice has a uid (1000) that another name in /etc/passwd has too, so the connector can't tell which of them is the member. Nothing was installed."},
		{"a second name for root's uid is root's", goodPasswd + "toor:x:0:0::/root:/bin/sh\n", "toor",
			"toor is the administrator account (uid 0), and the connector in its own account can't protect anything from the administrator. Choose the account the agent runs in, which is not an administrator's. Nothing was installed."},
		{"a system account stays allowed", goodPasswd + "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n", "bin", ""},
		{"uid 1", goodPasswd + "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n", "daemon", ""},
		{"a name with a control character is shown escaped", goodPasswd, "a\x1b[31mb",
			"a\\x1b[31mb isn't a local account (it isn't in /etc/passwd), and the connector works only with local accounts. Nothing was installed."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodSys().set("/etc/passwd", c.passwd)
			plan, code, out, errs := check(f, "", "--name", "work", "--member", c.member, "--yes")
			if c.want == "" {
				if plan == nil || code != 0 {
					t.Fatalf("refused: %q", errs)
				}
				return
			}
			if plan != nil || code != 1 || errs != fail1(c.want) || out != "" {
				t.Errorf("plan %v code %d\nstderr %q\nwant   %q", plan, code, errs, fail1(c.want))
			}
		})
	}
}

// A look that fails for any reason but "not there" refuses.
func TestLooksThatFailRefuse(t *testing.T) {
	perm := errors.New("permission denied")
	look := func(p string) string {
		return fail1("The connector could not look at " + p + " (permission denied), so it can't tell whether this computer can run it. Nothing was installed.")
	}
	cases := []struct {
		name string
		edit func(f *fakeSys)
		want string
	}{
		{"the name's folder", func(f *fakeSys) { f.statErr["/etc/vettid-agent/work"] = perm }, look("/etc/vettid-agent/work")},
		{"systemctl", func(f *fakeSys) { f.statErr["/usr/bin/systemctl"] = perm }, look("/usr/bin/systemctl")},
		{"pkaction", func(f *fakeSys) { f.statErr["/usr/bin/pkaction"] = perm }, look("/usr/bin/pkaction")},
		{"a polkitd program, with no pkaction", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/pkaction")
			f.statErr["/usr/libexec/polkitd"] = perm
		}, look("/usr/libexec/polkitd")},
		{"polkit's service file, with no pkaction", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/pkaction")
			f.statErr["/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service"] = perm
		}, look("/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service")},
		{"dpkg", func(f *fakeSys) { f.statErr["/usr/bin/dpkg"] = perm }, look("/usr/bin/dpkg")},
		{"memfd_noexec", func(f *fakeSys) {
			f.files["/proc/sys/vm/memfd_noexec"] = "0\n"
			f.statErr["/proc/sys/vm/memfd_noexec"] = perm
		}, look("/proc/sys/vm/memfd_noexec")},
		{"an rpm database folder that can't be listed", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/rpm"] = true
			f.dirs["/var/lib/rpm"] = nil
			f.dirErr["/var/lib/rpm"] = perm
		}, look("/var/lib/rpm")},
		{"a pacman database folder that can't be listed", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/pacman"] = true
			f.dirs["/var/lib/pacman/local"] = nil
			f.dirErr["/var/lib/pacman/local"] = perm
		}, look("/var/lib/pacman/local")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodSys()
			c.edit(f)
			plan, code, _, errs := check(f, "", base...)
			if plan != nil || code != 1 || errs != c.want {
				t.Errorf("plan %v code %d\nstderr %q\nwant   %q", plan, code, errs, c.want)
			}
		})
	}
}

func TestPlatformMore(t *testing.T) {
	plat := func(what string) string { return platformText(what) }
	cases := []struct {
		name string
		edit func(f *fakeSys)
		want string // "" passes
	}{
		{"memfd negative", func(f *fakeSys) { f.files["/proc/sys/vm/memfd_noexec"] = "-1\n" }, plat("vm.memfd_noexec below 2 (it could not be read)")},
		{"memfd read error", func(f *fakeSys) { f.readErr = map[string]error{"/proc/sys/vm/memfd_noexec": errors.New("boom")} }, plat("vm.memfd_noexec below 2 (it could not be read)")},
		{"systemctl's first word is not systemd", func(f *fakeSys) { f.out["/usr/bin/systemctl --version"] = "foo 255 (255.4)\n" }, plat("systemd 252 or later (this is unknown)")},
		{"systemd release candidate", func(f *fakeSys) { f.out["/usr/bin/systemctl --version"] = "systemd 252~rc1 (252~rc1-1)\n" }, plat("systemd 252 or later (this is unknown)")},
		{"systemd 252 with a distribution suffix", func(f *fakeSys) { f.out["/usr/bin/systemctl --version"] = "systemd 252 (252.39-1~deb12u1)\n" }, ""},
		{"pkaction exits non-zero", func(f *fakeSys) { f.outCode["/usr/bin/pkaction --version"] = 1 }, plat("polkit 122 or later (this is unknown)")},
		{"pkaction run fails", func(f *fakeSys) { f.outErr["/usr/bin/pkaction --version"] = errors.New("x") }, plat("polkit 122 or later (this is unknown)")},
		{"pkaction release candidate", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "pkaction version 124~rc1\n" }, plat("polkit 122 or later (this is unknown)")},
		{"pkaction trailing letters", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "pkaction version 124x\n" }, plat("polkit 122 or later (this is unknown)")},
		{"pkaction with the rest of the line", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "pkaction version 124 (extra)\n" }, ""},
		{"pkaction, wrong first words", func(f *fakeSys) { f.out["/usr/bin/pkaction --version"] = "pkexec version 124\n" }, plat("polkit 122 or later (this is unknown)")},
		{"polkit present by its service file only, too old to read", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/pkaction")
			f.exist["/etc/dbus-1/system-services/org.freedesktop.PolicyKit1.service"] = true
		}, plat("polkit 122 or later (this is unknown)")},
		{"pkaction not executable", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/pkaction")
			f.files["/usr/bin/pkaction"] = "x"
		}, ""},
		{"dpkg not executable", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.files["/usr/bin/dpkg"] = "x"
		}, plat("dpkg, rpm or pacman as its package manager")},
		{"dpkg status empty", func(f *fakeSys) {
			delete(f.exist, "/var/lib/dpkg/status")
			f.files["/var/lib/dpkg/status"] = ""
		}, plat("dpkg, rpm or pacman as its package manager")},
		{"rpm with no database", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/rpm"] = true
		}, plat("dpkg, rpm or pacman as its package manager")},
		{"rpm with an empty database folder", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/rpm"] = true
			f.dirs["/var/lib/rpm"] = nil
		}, plat("dpkg, rpm or pacman as its package manager")},
		{"rpm with the database in /var/lib/rpm", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/rpm"] = true
			f.dirs["/var/lib/rpm"] = []string{"rpmdb.sqlite"}
		}, ""},
		{"pacman with no database", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/pacman"] = true
		}, plat("dpkg, rpm or pacman as its package manager")},
		{"pacman with an empty local folder", func(f *fakeSys) {
			delete(f.exist, "/usr/bin/dpkg")
			f.exist["/usr/bin/pacman"] = true
			f.dirs["/var/lib/pacman/local"] = nil
		}, plat("dpkg, rpm or pacman as its package manager")},
		{"a tool is there with no database, and another has one", func(f *fakeSys) {
			f.exist["/usr/bin/rpm"] = true
			f.dirs["/var/lib/rpm"] = nil
		}, ""},
		{"a 32-character name is valid", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodSys()
			if c.edit != nil {
				c.edit(f)
			}
			args := base
			if strings.HasPrefix(c.name, "a 32") {
				args = []string{"--name", strings.Repeat("a", 32), "--member", "alice", "--yes"}
			}
			plan, code, _, errs := check(f, "", args...)
			if c.want == "" {
				if plan == nil || code != 0 {
					t.Fatalf("refused: %q", errs)
				}
				return
			}
			if plan != nil || code != 1 || errs != c.want {
				t.Errorf("plan %v code %d\nstderr %q\nwant   %q", plan, code, errs, c.want)
			}
		})
	}
	// A 33-character name is not a pairing's name.
	if plan, code, _, _ := check(goodSys(), "", "--name", strings.Repeat("a", 33), "--member", "alice", "--yes"); plan != nil || code != 2 {
		t.Errorf("33 characters: %v %d", plan, code)
	}
}

func TestMqueueAndSwapRefusals(t *testing.T) {
	cases := []struct {
		name string
		edit func(f *fakeSys)
		want string
	}{
		{"a probe that fails has its own text", func(f *fakeSys) { f.mq, f.mqErr = false, errors.New("the unit exited 1") },
			"The connector could not check whether this systemd (255) gives each service its own message queues (/dev/mqueue): the unit exited 1. Nothing was installed."},
		{"an error with a private answer still refuses", func(f *fakeSys) { f.mq, f.mqErr = true, errors.New("x\x1b[0m") },
			"The connector could not check whether this systemd (255) gives each service its own message queues (/dev/mqueue): x\\x1b[0m. Nothing was installed."},
		{"noswap probe fails", func(f *fakeSys) {
			f.noswap, f.noswapErr = false, errors.New("a tmpfs for the probe: operation not permitted")
		},
			"The connector could not try whether this computer can keep the connector's run folder out of swap (a tmpfs for the probe: operation not permitted). Nothing was installed."},
		{"an empty core pattern", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "\n" },
			"This computer's core pattern is empty, so the connector can't tell where the memory of a crashed program goes, and a program run with a secret could leave the secret where the connector can't protect it. Nothing was installed."},
		{"a core pattern with an escape", func(f *fakeSys) { f.files["/proc/sys/kernel/core_pattern"] = "|/opt/x\x1b[31m %p\n" },
			"This computer hands the memory of crashed programs to |/opt/x\\x1b[31m %p, which the connector doesn't know, so a program run with a secret could leave the secret where the connector can't protect it. Nothing was installed."},
		{"a core pattern that can't be read has an escaped error", func(f *fakeSys) { f.readErr = map[string]error{"/proc/sys/kernel/core_pattern": errors.New("bad\x07")} },
			"The connector could not read where this computer hands the memory of crashed programs (bad\\x07), so it can't tell whether a secret would be protected. Nothing was installed."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := goodSys()
			c.edit(f)
			plan, code, _, errs := check(f, "", base...)
			if plan != nil || code != 1 || errs != fail1(c.want) {
				t.Errorf("plan %v code %d\nstderr %q\nwant   %q", plan, code, errs, fail1(c.want))
			}
		})
	}
}

// brokenReader fails after its text.
type brokenReader struct{ text string }

func (b *brokenReader) Read(p []byte) (int, error) {
	if b.text == "" {
		return 0, errors.New("read failed")
	}
	n := copy(p, b.text)
	b.text = b.text[n:]
	return n, nil
}

func TestConfirmationLimits(t *testing.T) {
	args := []string{"--name", "work", "--member", "alice"}
	// A read error is a no, even after a "y".
	f := goodSys()
	var o, e strings.Builder
	plan, code := CheckLinux(args, f, &brokenReader{text: "y"}, &o, &e)
	if plan != nil || code != 1 || !strings.HasSuffix(o.String(), "Nothing was installed.\n") {
		t.Errorf("read error: %v %d %q", plan, code, o.String())
	}
	// A very long line is read only to a limit, and is no.
	long := strings.Repeat("y", 1<<20) + "\n"
	r := strings.NewReader(long)
	plan, code = CheckLinux(args, goodSys(), r, io.Discard, io.Discard)
	if plan != nil || code != 1 {
		t.Errorf("long line: %v %d", plan, code)
	}
	if left := r.Len(); len(long)-left > 300 {
		t.Errorf("read %d bytes", len(long)-left)
	}
	// A "yes" within the limit, with a tail of spaces, is yes.
	if plan, _, _, _ := check(goodSys(), "yes"+strings.Repeat(" ", 100)+"\n", args...); plan == nil {
		t.Error("yes with spaces")
	}
}

func TestEsc(t *testing.T) {
	cases := map[string]string{
		"plain text":         "plain text",
		"café ñ 日本":          "café ñ 日本",
		"a\x1bb":             `a\x1bb`,
		"a\nb":               `a\x0ab`,
		"a\x7fb":             `a\x7fb`,
		"a\u0085b":           `a\u0085b`,
		"a\u202eb":           "a\\u202eb",
		"a\u2028b":           "a\\u2028b",
		"a\xffb":             `a\xffb`,
		"a\x00b":             `a\x00b`,
		"tab\there":          `tab\x09here`,
		"quotes \" and ' ok": `quotes " and ' ok`,
	}
	for in, want := range cases {
		if got := esc(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// --- the real probes, with fakes for what they run ---

type execCall struct {
	prog string
	args []string
}

// fakeExec answers by the last words of the command.
type fakeExec struct {
	calls []execCall
	// answers: key is "<which>:<stat|unit>", see answer().
	host, unit map[string]string // "id" and "type" -> stdout
	code       map[string]int
	err        error
}

func (f *fakeExec) run(prog, stdin string, args ...string) (string, int, error) {
	f.calls = append(f.calls, execCall{prog, append([]string(nil), args...)})
	if f.err != nil {
		return "", -1, f.err
	}
	side := f.host
	key := "host"
	if strings.HasSuffix(prog, "systemd-run") {
		side = f.unit
		key = "unit"
	}
	what := "id"
	for _, a := range args {
		if a == "-f" {
			what = "type"
		}
	}
	return side[what], f.code[key+":"+what], nil
}

func mqueueReal(fe *fakeExec) RealLinux {
	return RealLinux{exec: fe.run, stat: func(p string, _ bool) (FileStat, bool, error) {
		switch p {
		case "/usr/bin/systemd-run", "/usr/bin/stat":
			return FileStat{Regular: true, Exec: true, Size: 1}, true, nil
		}
		return FileStat{}, false, nil
	}}
}

func goodExec() *fakeExec {
	return &fakeExec{
		host: map[string]string{"id": "23:4\n", "type": "19800202\n"},
		unit: map[string]string{"id": "25:1\n", "type": "19800202\n"},
		code: map[string]int{},
	}
}

func TestPrivateMqueueProbe(t *testing.T) {
	fe := goodExec()
	private, err := mqueueReal(fe).PrivateMqueue()
	if err != nil || !private {
		t.Fatalf("%v %v", private, err)
	}
	// The unit gets PrivateIPC=yes and a runtime limit; the host and the
	// unit run the same stat program, each asked twice.
	var unitCalls, hostCalls int
	for _, c := range fe.calls {
		line := strings.Join(c.args, " ")
		if strings.HasSuffix(c.prog, "systemd-run") {
			unitCalls++
			for _, want := range []string{"--wait", "--pipe", "--quiet", "--collect", "-p PrivateIPC=yes", "-p RuntimeMaxSec=30", "/usr/bin/stat -L"} {
				if !strings.Contains(line, want) {
					t.Errorf("unit call %q lacks %q", line, want)
				}
			}
		} else {
			hostCalls++
			if c.prog != "/usr/bin/stat" {
				t.Errorf("host call by %q", c.prog)
			}
		}
	}
	if unitCalls != 2 || hostCalls != 2 {
		t.Errorf("%d unit and %d host calls", unitCalls, hostCalls)
	}
	cases := []struct {
		name string
		edit func(f *fakeExec)
		want string // "" private, "same", or the error
	}{
		{"same device and inode", func(f *fakeExec) { f.unit["id"] = "23:4\n" }, "same"},
		{"same device, another inode", func(f *fakeExec) { f.unit["id"] = "23:5\n" }, ""},
		{"another device, same inode", func(f *fakeExec) { f.unit["id"] = "24:4\n" }, ""},
		{"a unit answer with three numbers", func(f *fakeExec) { f.unit["id"] = "25:1:2\n" }, "in the unit: the device and inode gave an answer that is not read"},
		{"a unit answer with letters", func(f *fakeExec) { f.unit["id"] = "a:b\n" }, "in the unit: the device and inode gave an answer that is not read"},
		{"a unit answer of two lines", func(f *fakeExec) { f.unit["id"] = "25:1\n25:1\n" }, "in the unit: the device and inode gave an answer that is not read"},
		{"a unit answer that is empty", func(f *fakeExec) { f.unit["id"] = "" }, "in the unit: the device and inode gave an answer that is not read"},
		{"a unit answer with text", func(f *fakeExec) { f.unit["id"] = "25:1 (private)\n" }, "in the unit: the device and inode gave an answer that is not read"},
		{"a host answer that is empty", func(f *fakeExec) { f.host["id"] = "" }, "on the host: the device and inode gave an answer that is not read"},
		{"the unit's file system is not mqueue", func(f *fakeExec) { f.unit["type"] = "1021994\n" }, "in the unit: /dev/mqueue is not a message queue file system"},
		{"the host's file system is not mqueue", func(f *fakeExec) { f.host["type"] = "1021994\n" }, "on the host: /dev/mqueue is not a message queue file system"},
		{"a type that is not read", func(f *fakeExec) { f.unit["type"] = "tmpfs\n" }, "in the unit: the file system type gave an answer that is not read"},
		{"the unit exits 1", func(f *fakeExec) { f.code["unit:id"] = 1 }, "in the unit: the device and inode exited 1"},
		{"the host's stat exits 1", func(f *fakeExec) { f.code["host:id"] = 1 }, "on the host: the device and inode exited 1"},
		{"the type's stat exits 1", func(f *fakeExec) { f.code["unit:type"] = 1 }, "in the unit: the file system type exited 1"},
		{"the program can't run", func(f *fakeExec) { f.err = errors.New("no") }, "on the host: no"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fe := goodExec()
			c.edit(fe)
			private, err := mqueueReal(fe).PrivateMqueue()
			switch c.want {
			case "":
				if err != nil || !private {
					t.Errorf("%v %v", private, err)
				}
			case "same":
				if err != nil || private {
					t.Errorf("%v %v", private, err)
				}
			default:
				if err == nil || err.Error() != c.want || private {
					t.Errorf("%v %v, want %q", private, err, c.want)
				}
			}
		})
	}
	// No systemd-run or stat is an error.
	if _, err := (RealLinux{exec: goodExec().run, stat: func(string, bool) (FileStat, bool, error) { return FileStat{}, false, nil }}).PrivateMqueue(); err == nil {
		t.Error("no tools")
	}
	// A stat program that isn't executable is not used.
	if _, err := (RealLinux{exec: goodExec().run, stat: func(string, bool) (FileStat, bool, error) { return FileStat{Regular: true}, true, nil }}).PrivateMqueue(); err == nil {
		t.Error("stat not executable")
	}
}

func TestCgroupMagic(t *testing.T) {
	for _, c := range []struct {
		typ  int64
		want bool
	}{{unix.CGROUP2_SUPER_MAGIC, true}, {unix.CGROUP_SUPER_MAGIC, false}, {unix.TMPFS_MAGIC, false}, {0, false}} {
		r := RealLinux{statfs: func(_ string, st *unix.Statfs_t) error { st.Type = c.typ; return nil }}
		if got, err := r.CgroupV2(); err != nil || got != c.want {
			t.Errorf("%#x: %v %v", c.typ, got, err)
		}
	}
	r := RealLinux{statfs: func(string, *unix.Statfs_t) error { return unix.ENOENT }}
	if got, err := r.CgroupV2(); err == nil || got {
		t.Errorf("statfs error: %v %v", got, err)
	}
}

// fakeSwap records the probe's steps.
type fakeSwap struct {
	log       []string
	isolate   error
	mountErr  map[string]error // by target
	mkdirErr  error
	unmountEr map[string]error
	data      map[string]string
}

func (f *fakeSwap) Isolate() error { f.log = append(f.log, "isolate"); return f.isolate }
func (f *fakeSwap) Mount(fstype, target, data string, _ uintptr) error {
	f.log = append(f.log, "mount "+target)
	if f.data == nil {
		f.data = map[string]string{}
	}
	f.data[target] = data
	return f.mountErr[target]
}
func (f *fakeSwap) Mkdir(p string) error { f.log = append(f.log, "mkdir "+p); return f.mkdirErr }
func (f *fakeSwap) Unmount(p string) error {
	f.log = append(f.log, "unmount "+p)
	return f.unmountEr[p]
}

func TestNoSwapProbe(t *testing.T) {
	sw := &fakeSwap{}
	ok, err := RealLinux{swap: sw}.NoSwap()
	if !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	want := "isolate,mount /run,mkdir /run/vettid-noswap,mount /run/vettid-noswap,unmount /run/vettid-noswap,unmount /run"
	if got := strings.Join(sw.log, ","); got != want {
		t.Errorf("steps %s", got)
	}
	if d := sw.data["/run/vettid-noswap"]; d != "size=1M,noswap,mode=0700" {
		t.Errorf("mount data %q", d)
	}
	cases := []struct {
		name string
		sw   *fakeSwap
		ok   bool
		err  string
		log  string
	}{
		{"the option is not known (EINVAL)", &fakeSwap{mountErr: map[string]error{"/run/vettid-noswap": unix.EINVAL}}, false, "",
			"isolate,mount /run,mkdir /run/vettid-noswap,mount /run/vettid-noswap,unmount /run"},
		{"EPERM stops", &fakeSwap{mountErr: map[string]error{"/run/vettid-noswap": unix.EPERM}}, false, "the tmpfs with noswap: operation not permitted",
			"isolate,mount /run,mkdir /run/vettid-noswap,mount /run/vettid-noswap,unmount /run"},
		{"ENOMEM stops", &fakeSwap{mountErr: map[string]error{"/run/vettid-noswap": unix.ENOMEM}}, false, "the tmpfs with noswap: cannot allocate memory", ""},
		{"no namespace", &fakeSwap{isolate: unix.EPERM}, false, "a private mount namespace: operation not permitted", "isolate"},
		{"the plain tmpfs fails, EINVAL too", &fakeSwap{mountErr: map[string]error{"/run": unix.EINVAL}}, false, "a tmpfs for the probe: invalid argument", "isolate,mount /run"},
		{"mkdir fails", &fakeSwap{mkdirErr: unix.EACCES}, false, "a folder for the probe: permission denied", ""},
		{"unmount of the noswap tmpfs fails", &fakeSwap{unmountEr: map[string]error{"/run/vettid-noswap": unix.EBUSY}}, false, "the probe's tmpfs with noswap could not be unmounted: device or resource busy", ""},
		{"unmount of the outer tmpfs fails", &fakeSwap{unmountEr: map[string]error{"/run": unix.EBUSY}}, false, "the probe's tmpfs could not be unmounted: device or resource busy", ""},
		{"EINVAL and the outer unmount fails", &fakeSwap{mountErr: map[string]error{"/run/vettid-noswap": unix.EINVAL}, unmountEr: map[string]error{"/run": unix.EBUSY}}, false, "the probe's tmpfs could not be unmounted: device or resource busy", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, err := RealLinux{swap: c.sw}.NoSwap()
			switch {
			case c.err == "" && err != nil, c.err != "" && (err == nil || err.Error() != c.err), ok != c.ok:
				t.Errorf("%v %v, want %v %q", ok, err, c.ok, c.err)
			}
			if c.log != "" && strings.Join(c.sw.log, ",") != c.log {
				t.Errorf("steps %s", strings.Join(c.sw.log, ","))
			}
		})
	}
}

// The programs a probe runs: output that is cut off, a program ended by a
// signal and a program that ran too long are errors, not answers.
func TestRunRefusals(t *testing.T) {
	if out, code, err := run("/bin/sh", "", "-c", "echo hi; exit 3"); err != nil || code != 3 || out != "hi\n" {
		t.Errorf("exit 3: %q %d %v", out, code, err)
	}
	if _, _, err := run("/bin/sh", "", "-c", "kill -9 $$"); err == nil || !strings.Contains(err.Error(), "was ended by a signal") {
		t.Errorf("signal: %v", err)
	}
	if _, _, err := run("/bin/sh", "", "-c", "head -c 2000000 /dev/zero"); !errors.Is(err, errTooLong) {
		t.Errorf("long output: %v", err)
	}
	// A program that leaves another holding its output open is cut off.
	old := probeWaitDelay
	probeWaitDelay = 200 * time.Millisecond
	start := time.Now()
	_, _, err := run("/bin/sh", "", "-c", "sleep 3 & exit 0")
	probeWaitDelay = old
	if err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("a held pipe: %v after %v", err, time.Since(start))
	}
	if out, _, err := run("/bin/sh", "", "-c", "cat"); err != nil || out != "" {
		t.Errorf("stdin empty: %q %v", out, err)
	}
	if out, _, err := run("/bin/sh", "in", "-c", "cat"); err != nil || out != "in" {
		t.Errorf("stdin: %q %v", out, err)
	}
	if _, _, err := run("/nonexistent/prog", ""); err == nil {
		t.Error("missing program")
	}
}

func TestRealLinuxStat(t *testing.T) {
	dir := t.TempDir()
	r := RealLinux{}
	if _, ok, err := r.Stat(dir+"/nothing", false); ok || err != nil {
		t.Errorf("absent: %v %v", ok, err)
	}
	if _, ok, err := r.Stat("/etc/hostname/x", false); ok || err != nil {
		t.Errorf("ENOTDIR: %v %v", ok, err)
	}
	// Any other error is an error: a name that is too long is not "absent".
	if _, ok, err := r.Stat("/"+strings.Repeat("a", 300), false); ok || err == nil {
		t.Errorf("ENAMETOOLONG: %v %v", ok, err)
	}
	if st, ok, err := r.Stat(dir, true); !ok || err != nil || !st.Dir {
		t.Errorf("dir: %+v %v %v", st, ok, err)
	}
	// A folder that can't be searched gives an error, not "absent".
	if unix.Geteuid() != 0 {
		sub := dir + "/locked"
		if err := unix.Mkdir(sub, 0); err == nil {
			if _, ok, err := r.Stat(sub+"/x", false); ok || err == nil {
				t.Errorf("EACCES: %v %v", ok, err)
			}
			unix.Chmod(sub, 0o700)
		}
	}
	if fmt.Sprint(unix.ENOENT) == "" {
		t.Skip()
	}
}

// The polkit floor can't use syscred's or busask's number without a cycle;
// syscred's systemd floor is this package's own 252.
func TestSystemdFloorMatchesSyscred(t *testing.T) {
	if _, ok := syscred.ParseSystemdVersion("systemd 252\n"); !ok || minSystemd != 252 {
		t.Error("floor")
	}
}

// The probe never runs on the process's main thread: a goroutine that lands
// there holds it and runs the probe from another goroutine on another thread,
// then gives the main thread back.
func TestRunOffMainThread(t *testing.T) {
	old := isMainThread
	defer func() { isMainThread = old }()
	var tids []int
	calls := 0
	isMainThread = func() bool {
		calls++
		tids = append(tids, unix.Gettid())
		return calls == 1 // the first goroutine "is" on the main thread
	}
	ran, ranOn := 0, 0
	runOffMainThread(func() { ran++; ranOn = unix.Gettid() })
	if ran != 1 || calls != 2 {
		t.Fatalf("f ran %d times, the thread was looked at %d times", ran, calls)
	}
	if ranOn != tids[1] || ranOn == tids[0] {
		t.Errorf("f ran on %d; the held thread was %d, the second %d", ranOn, tids[0], tids[1])
	}
	// on a thread that isn't the main one, f runs there at once
	isMainThread = func() bool { return false }
	ran = 0
	runOffMainThread(func() { ran++ })
	if ran != 1 {
		t.Errorf("f ran %d times", ran)
	}
}

// RealLinux.TrialSeal counts only a run of systemd-creds that failed the
// seal as syscred.ErrTrialSealFailed; a tool that isn't there says nothing.
func TestRealTrialSealFailure(t *testing.T) {
	fail := &protect.CredSealer{
		Tool: func() (string, error) { return "/usr/bin/systemd-creds", nil },
		Exec: func(context.Context, string, []string, []string, []byte) ([]byte, []byte, int, error) {
			return nil, []byte("no TPM"), 1, nil
		},
	}
	if err := (RealLinux{sealer: fail}).TrialSeal("work"); !errors.Is(err, syscred.ErrTrialSealFailed) {
		t.Errorf("a failed seal: %v", err)
	}
	none := &protect.CredSealer{Tool: func() (string, error) { return "", errors.New("not found") }}
	if err := (RealLinux{sealer: none}).TrialSeal("work"); err == nil || errors.Is(err, syscred.ErrTrialSealFailed) {
		t.Errorf("no tool: %v", err)
	}
	ok := &protect.CredSealer{
		Tool: func() (string, error) { return "/usr/bin/systemd-creds", nil },
		Exec: func(context.Context, string, []string, []string, []byte) ([]byte, []byte, int, error) {
			return nil, nil, 0, nil
		},
	}
	if err := (RealLinux{sealer: ok}).TrialSeal("work"); err != nil {
		t.Errorf("a seal that works: %v", err)
	}
}
