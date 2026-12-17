//go:build linux

package channel

import (
	"errors"
	"fmt"
	"strings"
	"testing"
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
	db, err := parseAccountDB(strings.NewReader("# c\n\n+@nis\nroot:x:0:0::/root:/bin/sh\n"), strings.NewReader("root:x:0:\nadm:x:4:a,b\n"))
	if err != nil || len(db.users) != 1 || len(db.groups) != 2 || len(db.groups[1].members) != 2 {
		t.Fatalf("%+v %v", db, err)
	}
	for _, bad := range [][2]string{{"root:x:zero:0::/:/\n", ""}, {"root:x\n", ""}, {"", "g:x:y:\n"}, {"", "g:x\n"}} {
		if _, err := parseAccountDB(strings.NewReader(bad[0]), strings.NewReader(bad[1])); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
