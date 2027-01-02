//go:build linux

package channel

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A pairing's accounts as install makes them (AGENT-LINUX-RUNTIME §2):
// uids 990 (connector), 991 and 992 (runners), the member 1001.
type dbBuilder struct {
	n               string
	passwd, group   []string
	memberGroupGID  int
	connGID, r1, r2 int
}

func newDB(n string) *dbBuilder {
	b := &dbBuilder{n: n, memberGroupGID: 1500, connGID: 990, r1: 991, r2: 992}
	b.passwd = []string{
		"root:x:0:0:root:/root:/bin/bash",
		"alice:x:1001:1001::/home/alice:/bin/bash",
		fmt.Sprintf("%s:x:990:990::/nonexistent:/usr/sbin/nologin", ConnectorUser(n)),
		fmt.Sprintf("%s:x:991:991::/nonexistent:/usr/sbin/nologin", RunnerUser(n, 1)),
		fmt.Sprintf("%s:x:992:992::/nonexistent:/usr/sbin/nologin", RunnerUser(n, 2)),
	}
	b.group = []string{
		"root:x:0:",
		"disk:x:6:",
		"alice:x:1001:",
		fmt.Sprintf("%s:x:990:", ConnectorUser(n)),
		fmt.Sprintf("%s:x:991:", RunnerUser(n, 1)),
		fmt.Sprintf("%s:x:992:", RunnerUser(n, 2)),
		fmt.Sprintf("%s:x:1500:alice", MemberGroup(n)),
	}
	return b
}

func (b *dbBuilder) db(t *testing.T) *accountDB {
	t.Helper()
	db, err := parseAccountDB(strings.NewReader(strings.Join(b.passwd, "\n")+"\n"), strings.NewReader(strings.Join(b.group, "\n")+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func goodCfg() ServiceConfig {
	return ServiceConfig{MemberUID: 1001, ConnectorUID: 990, RunnerUIDs: []uint32{991, 992}}
}

func (b *dbBuilder) replace(list *[]string, prefix, line string) {
	for i, l := range *list {
		if strings.HasPrefix(l, prefix) {
			(*list)[i] = line
			return
		}
	}
	panic("no line " + prefix)
}

func TestAccountsPass(t *testing.T) {
	b := newDB("work")
	if err := checkAccounts(b.db(t), "work", goodCfg(), 990); err != nil {
		t.Fatal(err)
	}
}

func reasonOf(err error) Reason {
	var ae *AccountsError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return Reason("not an AccountsError: " + fmt.Sprint(err))
}

func TestAccountsRefusals(t *testing.T) {
	const n = "work"
	cu, r1, r2, mg := ConnectorUser(n), RunnerUser(n, 1), RunnerUser(n, 2), MemberGroup(n)
	for _, tc := range []struct {
		name   string
		mutate func(b *dbBuilder, cfg *ServiceConfig, own *uint32)
		want   Reason
	}{
		{"the member is root", func(b *dbBuilder, c *ServiceConfig, _ *uint32) { c.MemberUID = 0 }, ReasonMemberIsRoot},
		{"the service is not the connector's account", func(_ *dbBuilder, _ *ServiceConfig, own *uint32) { *own = 991 }, ReasonAccountMissing},
		{"the connector's uid differs from the database's", func(_ *dbBuilder, c *ServiceConfig, _ *uint32) { c.ConnectorUID = 980 }, ReasonAccountMissing},
		{"a runner's uid differs from the database's", func(_ *dbBuilder, c *ServiceConfig, _ *uint32) { c.RunnerUIDs[1] = 981 }, ReasonAccountMissing},
		{"a runner is missing", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.passwd = b.passwd[:4] }, ReasonAccountMissing},
		{"the member is not in the database", func(_ *dbBuilder, c *ServiceConfig, _ *uint32) { c.MemberUID = 2002 }, ReasonAccountMissing},
		{"the member's group is missing", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = b.group[:6] }, ReasonAccountMissing},
		{"the connector is the member", func(b *dbBuilder, c *ServiceConfig, _ *uint32) { c.MemberUID = 990 }, ReasonConnectorIsMember},
		{"the connector is uid 0", func(b *dbBuilder, c *ServiceConfig, own *uint32) {
			b.replace(&b.passwd, cu, cu+":x:0:990::/:/usr/sbin/nologin")
			c.ConnectorUID, *own = 0, 0
		}, ReasonConnectorIsMember},
		{"a runner is the member", func(b *dbBuilder, c *ServiceConfig, _ *uint32) { c.MemberUID = 992 }, ReasonRunnerIsMember},
		{"a runner is uid 0", func(b *dbBuilder, c *ServiceConfig, _ *uint32) {
			b.replace(&b.passwd, r1, r1+":x:0:991::/:/usr/sbin/nologin")
			c.RunnerUIDs[0] = 0
		}, ReasonRunnerIsMember},
		{"the runners share a uid", func(b *dbBuilder, c *ServiceConfig, _ *uint32) {
			b.replace(&b.passwd, r2, r2+":x:991:992::/:/usr/sbin/nologin")
			c.RunnerUIDs[1] = 991
		}, ReasonRunnersNotApart},
		{"a runner has the connector's uid", func(b *dbBuilder, c *ServiceConfig, _ *uint32) {
			b.replace(&b.passwd, r2, r2+":x:990:992::/:/usr/sbin/nologin")
			c.RunnerUIDs[1] = 990
		}, ReasonRunnersNotApart},
		{"the connector is in disk", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.replace(&b.group, "disk:", "disk:x:6:"+cu) }, ReasonConnectorAdmin},
		{"the connector's primary group is a second name for disk", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, "storage:x:6:")
			b.replace(&b.passwd, cu, cu+":x:990:6::/nonexistent:/usr/sbin/nologin")
		}, ReasonConnectorAdmin},
		{"the connector is in gid 0 by a second name", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, "wheel0:x:0:"+cu)
		}, ReasonConnectorAdmin},
		{"the connector is in sudo", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = append(b.group, "sudo:x:27:"+cu) }, ReasonConnectorAdmin},
		{"the connector is in wheel", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = append(b.group, "wheel:x:10:"+cu) }, ReasonConnectorAdmin},
		{"the connector is in admin", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = append(b.group, "admin:x:120:"+cu) }, ReasonConnectorAdmin},
		{"the connector is in sudo's gid by another name", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, "sudo:x:27:", "ops:x:27:"+cu)
		}, ReasonConnectorAdmin},
		{"a runner is in sudo", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = append(b.group, "sudo:x:27:"+r1) }, ReasonRunnerAdmin},
		{"a runner is in wheel", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = append(b.group, "wheel:x:10:"+r2) }, ReasonRunnerAdmin},
		{"a runner is in admin", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = append(b.group, "admin:x:120:"+r1) }, ReasonRunnerAdmin},
		{"a runner's primary group is wheel's gid", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, "wheel:x:10:")
			b.replace(&b.passwd, r2, r2+":x:992:10::/:/usr/sbin/nologin")
		}, ReasonRunnerAdmin},
		{"the connector's primary group is not its own", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, "other:x:4242:")
			b.replace(&b.passwd, cu, cu+":x:990:4242::/nonexistent:/usr/sbin/nologin")
		}, ReasonAccountMissing},
		{"the connector's account is in the database twice", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, cu+":x:5000:990::/:/usr/sbin/nologin")
		}, ReasonAccountAliased},
		{"a runner's account is in the database twice", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, r2+":x:5000:992::/:/usr/sbin/nologin")
		}, ReasonAccountAliased},
		{"the connector's group is in the database twice", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, cu+":x:5000:")
		}, ReasonAccountAliased},
		{"a runner's group is in the database twice", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, r1+":x:5000:")
		}, ReasonAccountAliased},
		{"the member group is in the database twice", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, mg+":x:5000:")
		}, ReasonAccountAliased},
		{"the connector's group lists a member", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "bob:x:1002:1002::/home/bob:/bin/bash")
			b.replace(&b.group, cu+":", cu+":x:990:bob")
		}, ReasonConnectorGroup},
		{"the connector lists itself in its group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, cu+":", cu+":x:990:"+cu)
		}, ReasonConnectorGroup},
		{"the connector's group is another user's primary group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "bob:x:1002:990::/home/bob:/bin/bash")
		}, ReasonConnectorGroup},
		{"a second name for the connector's gid has a member", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "bob:x:1002:1002::/home/bob:/bin/bash")
			b.group = append(b.group, "again:x:990:bob")
		}, ReasonConnectorGroup},
		{"a runner is in docker", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) { b.group = append(b.group, "docker:x:998:"+r2) }, ReasonRunnerAdmin},
		{"a runner is in the connector's group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, cu+":", cu+":x:990:"+r1)
		}, ReasonRunnerGrouped},
		{"a runner is in the member's group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, mg+":", mg+":x:1500:alice,"+r2)
		}, ReasonRunnerGrouped},
		{"a runner's primary group is the connector's", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.passwd, r1, r1+":x:991:990::/:/usr/sbin/nologin")
		}, ReasonRunnerGrouped},
		{"the connector is in the member's group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, mg+":", mg+":x:1500:alice,"+cu)
		}, ReasonConnectorInMember},
		{"the member is in the connector's group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, cu+":", cu+":x:990:alice")
		}, ReasonMemberInConnector},
		{"the member's primary group is the connector's", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.passwd, "alice:", "alice:x:1001:990::/home/alice:/bin/bash")
		}, ReasonMemberInConnector},
		{"a second name with the member's uid is in the connector's group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "alice2:x:1001:1001::/home/alice:/bin/bash")
			b.replace(&b.group, cu+":", cu+":x:990:alice2")
		}, ReasonAccountAliased},
		{"a second name with the connector's uid is in the member's group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "svc2:x:990:990::/:/usr/sbin/nologin")
			b.replace(&b.group, mg+":", mg+":x:1500:alice,svc2")
		}, ReasonAccountAliased},
		{"a second name with a runner's uid is in the connector's group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "run2:x:992:992::/:/usr/sbin/nologin")
			b.replace(&b.group, cu+":", cu+":x:990:run2")
		}, ReasonAccountAliased},
		{"a runner's group has a member", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, r1+":", r1+":x:991:alice")
		}, ReasonRunnerGroupShared},
		{"a runner's group is another user's primary group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "bob:x:1002:992::/home/bob:/bin/bash")
		}, ReasonRunnerGroupShared},
		{"a second name for a runner's gid has a member", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, "again:x:992:alice")
		}, ReasonRunnerGroupShared},
		{"a runner's group is gone", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.passwd, r2, r2+":x:992:993::/:/usr/sbin/nologin")
		}, ReasonRunnerGroupShared},
		{"a runner's primary group is not the group of its own name", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, r1+":", r1+":x:5001:")
			b.group = append(b.group, "spare:x:991:")
		}, ReasonAccountMissing},
		{"a runner has no group of its own name", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, r2+":", "other2:x:992:")
		}, ReasonAccountMissing},
		{"the member group lists another account", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "bob:x:1002:1002::/home/bob:/bin/bash")
			b.replace(&b.group, mg+":", mg+":x:1500:alice,bob")
		}, ReasonMemberGroup},
		{"the member group lists only another account", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.replace(&b.group, mg+":", mg+":x:1500:bob")
		}, ReasonMemberGroup},
		{"the member group is another user's primary group", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.passwd = append(b.passwd, "bob:x:1002:1500::/home/bob:/bin/bash")
		}, ReasonMemberGroup},
		{"a second name for the member group's gid lists another account", func(b *dbBuilder, _ *ServiceConfig, _ *uint32) {
			b.group = append(b.group, "again:x:1500:bob")
		}, ReasonMemberGroup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, cfg, own := newDB(n), goodCfg(), uint32(990)
			cfg.RunnerUIDs = []uint32{991, 992}
			tc.mutate(b, &cfg, &own)
			if got := reasonOf(checkAccounts(b.db(t), n, cfg, own)); got != tc.want {
				t.Errorf("reason %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseAccountDB(t *testing.T) {
	db, err := parseAccountDB(strings.NewReader("# c\n\nroot:x:0:0::/root:/bin/sh\n"), strings.NewReader("root:x:0:\nadm:x:4:a,b\n"))
	if err != nil || len(db.users) != 1 || len(db.groups) != 2 || len(db.groups[1].members) != 2 {
		t.Fatalf("%+v %v", db, err)
	}
	for _, bad := range [][2]string{
		{"root:x:zero:0::/:/\n", ""}, {"root:x\n", ""}, {"", "g:x:y:\n"}, {"", "g:x\n"},
		// Field counts: all 7 and all 4, no more, no fewer.
		{"root:x:0:0\n", ""}, {"root:x:0:0:r:/root\n", ""}, {"root:x:0:0:r:/root:/bin/sh:extra\n", ""},
		{"", "g:x:4\n"}, {"", "g:x:4:a:extra\n"},
		// NIS compat lines, with or without a uid, are refused.
		{"+@nis\n", ""}, {"+::::::\n", ""}, {"+bob:x:0:0::/:/bin/sh\n", ""}, {"-bob\n", ""}, {"-bob:x:0:0::/:/bin/sh\n", ""},
		{"", "+@nis\n"}, {"", "+:::\n"}, {"", "+g:x:4:\n"}, {"", "-g\n"},
		// White space around a name or a member.
		{" root:x:0:0::/root:/bin/sh\n", ""}, {"root :x:0:0::/root:/bin/sh\n", ""},
		{"", " adm:x:4:\n"}, {"", "adm :x:4:\n"}, {"", "adm:x:4:a, b\n"}, {"", "adm:x:4:a ,b\n"}, {"", "adm:x:4: a\n"},
		{":x:0:0::/:/bin/sh\n", ""}, {"", ":x:4:\n"},
		// A NUL byte anywhere in a line: C readers stop there.
		{"root:x:0:0::/root:/bin/sh\x00:evil\n", ""}, {"ro\x00ot:x:0:0::/root:/bin/sh\n", ""},
		{"", "adm:x:4:a\x00,b\n"}, {"", "adm:x:4:a\n\x00\n"},
	} {
		if _, err := parseAccountDB(strings.NewReader(bad[0]), strings.NewReader(bad[1])); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHeldGroups(t *testing.T) {
	const n = "work"
	b := newDB(n)
	b.group = append(b.group, "docker:x:998:", "storage:x:6:", "sudo:x:27:")
	db := b.db(t)
	for _, tc := range []struct {
		name string
		held []uint32
		want bool
	}{
		{"its own group only", []uint32{990, 990}, false},
		{"an unnamed group, effective", []uint32{990, 4242}, true},
		{"an unnamed group, supplementary", []uint32{990, 990, 990, 4242}, true},
		{"an unnamed real gid", []uint32{4242, 990}, true},
		{"an unrelated named group", []uint32{990, 1001}, true},
		{"sudo's gid", []uint32{990, 27}, true},
		{"no gids at all", nil, false},
		{"gid 0 as the effective gid", []uint32{990, 0}, true},
		{"gid 0 supplementary", []uint32{990, 990, 0}, true},
		{"docker", []uint32{990, 998}, true},
		{"disk, by gid", []uint32{990, 6}, true},
		{"the member group", []uint32{990, 1500}, true},
	} {
		err := checkHeldGroups(db, n, tc.held)
		if (err != nil) != tc.want || (err != nil && reasonOf(err) != ReasonServiceGroups) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// Gid 0 counts with no group of that gid in the database.
	nb := newDB(n)
	nb.group = nb.group[1:]
	if err := checkHeldGroups(nb.db(t), n, []uint32{990, 0}); err == nil {
		t.Error("gid 0 held, with no group 0 in the database, passed")
	}
	// Through CheckAccounts, with the databases of the test's own.
	dir := t.TempDir()
	pw, gr := dir+"/passwd", dir+"/group"
	if err := os.WriteFile(pw, []byte(strings.Join(b.passwd, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gr, []byte(strings.Join(b.group, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldP, oldG, oldH := passwdPath, groupPath, heldGroups
	defer func() { passwdPath, groupPath, heldGroups = oldP, oldG, oldH }()
	passwdPath, groupPath = pw, gr
	heldGroups = func() ([]uint32, error) { return []uint32{990, 1500}, nil }
	if got := reasonOf(CheckAccounts(n, goodCfg(), 990)); got != ReasonServiceGroups {
		t.Errorf("the member group held: %q", got)
	}
	heldGroups = func() ([]uint32, error) { return []uint32{990}, nil }
	if err := CheckAccounts(n, goodCfg(), 990); err != nil {
		t.Errorf("a clean service: %v", err)
	}
	heldGroups = func() ([]uint32, error) { return nil, errors.New("no groups") }
	if err := CheckAccounts(n, goodCfg(), 990); err == nil {
		t.Error("unreadable groups passed")
	}
}

func TestParseAccountDBLongGroupLine(t *testing.T) {
	var members []string
	for i := 0; i < 20000; i++ {
		members = append(members, fmt.Sprintf("user%05d", i))
	}
	line := "big:x:5000:" + strings.Join(members, ",") + "\n"
	if len(line) < 100000 {
		t.Fatal("the line is not long")
	}
	db, err := parseAccountDB(strings.NewReader(""), strings.NewReader(line))
	if err != nil || len(db.groups) != 1 || len(db.groups[0].members) != 20000 {
		t.Fatalf("a long group line: %v", err)
	}
	// Past the bound the check fails, not cut.
	if _, err := parseAccountDB(strings.NewReader(""), strings.NewReader("big:x:1:"+strings.Repeat("a", maxDBLine)+"\n")); err == nil {
		t.Error("a line past the bound was read")
	}
}

// The local databases are read only as regular files: a link at the end, a
// FIFO (which is not waited on) or a folder in place of either file is an
// error, never read as the database.
func TestReadAccountDBRefusesWhatIsNotARegularFile(t *testing.T) {
	dir := t.TempDir()
	pw, gr := dir+"/passwd", dir+"/group"
	if err := os.WriteFile(pw, []byte("a:x:1:1::/h:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gr, []byte("a:x:1:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldP, oldG := passwdPath, groupPath
	defer func() { passwdPath, groupPath = oldP, oldG }()
	passwdPath, groupPath = pw, gr
	if _, err := readAccountDB(); err != nil {
		t.Fatalf("plain files: %v", err)
	}
	link, fifo := dir+"/link", dir+"/fifo"
	if err := os.Symlink(gr, link); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link, fifo, dir} {
		for _, which := range []*string{&passwdPath, &groupPath} {
			passwdPath, groupPath = pw, gr
			*which = bad
			done := make(chan error, 1)
			go func() { _, err := readAccountDB(); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Errorf("%s was read", bad)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the read waited", bad)
			}
		}
	}
}

func TestCheckAccountsFilesIgnoresTheCallersGroups(t *testing.T) {
	n := "work"
	b := newDB(n)
	dir := t.TempDir()
	pw, gr := dir+"/passwd", dir+"/group"
	if err := os.WriteFile(pw, []byte(strings.Join(b.passwd, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gr, []byte(strings.Join(b.group, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldP, oldG, oldH := passwdPath, groupPath, heldGroups
	defer func() { passwdPath, groupPath, heldGroups = oldP, oldG, oldH }()
	passwdPath, groupPath = pw, gr
	// The caller (root, at install) holds group 0: the service's check of
	// held groups would refuse, this one does not look at them.
	heldGroups = func() ([]uint32, error) { return []uint32{0}, nil }
	if err := CheckAccountsFiles(n, goodCfg(), 990); err != nil {
		t.Errorf("good databases: %v", err)
	}
	if got := reasonOf(CheckAccounts(n, goodCfg(), 990)); got != ReasonServiceGroups {
		t.Errorf("the service's own check: %q", got)
	}
	// It still judges the databases: the member in the connector's group.
	b.replace(&b.group, ConnectorUser(n)+":", ConnectorUser(n)+":x:990:alice")
	if err := os.WriteFile(gr, []byte(strings.Join(b.group, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := reasonOf(CheckAccountsFiles(n, goodCfg(), 990)); got != ReasonMemberInConnector {
		t.Errorf("a member in the connector's group: %q", got)
	}
	// Databases that can't be read are an error of another kind than a
	// refusal of the accounts.
	passwdPath = dir + "/missing"
	var ae *AccountsError
	if err := CheckAccountsFiles(n, goodCfg(), 990); err == nil || errors.As(err, &ae) {
		t.Errorf("unreadable databases: %v", err)
	}
}
