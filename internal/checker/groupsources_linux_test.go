//go:build linux

package checker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Group sources (AGENT-LINUX-RUNTIME §11.4, "Group sources"; §13).

// gsRoot is a fake root folder with this nsswitch.conf and these paths (a
// trailing "/" makes a folder).
func gsRoot(t *testing.T, nss string, paths ...string) string {
	t.Helper()
	root := t.TempDir()
	gsPut(t, root, "/etc/nsswitch.conf", nss)
	// PID 1 serves io.systemd.DynamicUser from early boot, so the folder
	// always lists it (gsRootBare is without).
	gsPut(t, root, "/run/systemd/userdb/"+dynamicUserService, "")
	for _, p := range paths {
		gsPut(t, root, p, "")
	}
	return root
}

// gsRootBare is gsRoot without the entry PID 1 always serves.
func gsRootBare(t *testing.T, nss string, paths ...string) string {
	t.Helper()
	root := t.TempDir()
	gsPut(t, root, "/etc/nsswitch.conf", nss)
	for _, p := range paths {
		gsPut(t, root, p, "")
	}
	return root
}

func gsPut(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	// An entry of /run/systemd/userdb/ is a socket, and the two links are
	// links to the Multiplexer, as systemd makes them.
	if d, n := filepath.Split(rel); d == "/run/systemd/userdb/" && n != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if n == "io.systemd.DropIn" || n == "io.systemd.NameServiceSwitch" {
			err = os.Symlink("io.systemd.Multiplexer", p)
		} else {
			err = unix.Mknod(p, unix.S_IFSOCK|0o644, 0)
		}
		if err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		return
	}
	if strings.HasSuffix(rel, "/") {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// passRoot is a root that passes, for the tests of the scans themselves.
func passRoot(t *testing.T) string { return gsRoot(t, "passwd: files\ngroup: files\n") }

// stockServices are the entries of /run/systemd/userdb/ of a desktop with GDM
// and systemd-nsresourced running.
var stockServices = []string{
	"/run/systemd/userdb/io.systemd.DynamicUser", "/run/systemd/userdb/io.systemd.Machine",
	"/run/systemd/userdb/io.systemd.Home", "/run/systemd/userdb/io.systemd.Multiplexer",
	"/run/systemd/userdb/io.systemd.NamespaceResource", "/run/systemd/userdb/org.gnome.DisplayManager",
	"/run/systemd/userdb/io.systemd.DropIn", "/run/systemd/userdb/io.systemd.NameServiceSwitch",
}

func TestGroupSourcesPass(t *testing.T) {
	for name, c := range map[string]struct {
		nss   string
		paths []string
	}{
		"debian 12":                       {"passwd: files\ngroup: files\ninitgroups: files\n", nil},
		"debian 13":                       {"passwd: files systemd\ngroup: files systemd\n", stockServices},
		"ubuntu desktop":                  {"passwd: files systemd\ngroup: files systemd sss\n# comment\nshadow: files\n", append([]string{"/etc/userdb/", "/var/lib/sss/mc/", "/etc/sssd/conf.d/"}, stockServices...)},
		"fedora 44":                       {"passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n", stockServices},
		"merge after files":               {"passwd: files\ngroup: files [SUCCESS=merge] systemd\ninitgroups: files [SUCCESS=merge] systemd\n", nil},
		"merge after every word":          {"passwd: files systemd sss\ngroup: files [SUCCESS=merge] sss [success=MERGE] systemd [Success=Merge]\ninitgroups: files systemd [SUCCESS=merge]\n", nil},
		"last line a comment, no newline": {"passwd: files\ngroup: files\n# last", nil},
		"last line blank, no newline":     {"passwd: files\ngroup: files\n \t", nil},
		"uppercase line ignored":          {"passwd: files\ngroup: files\nGROUP: ldap\nPasswd: ldap\nInitgroups: ldap\n", nil},
		"comment with backslash":          {"# old \\\npasswd: files\ngroup: files\n", nil},
		"comment after blanks":            {"passwd: files\n\v\f# \x01\xff\x7f\ngroup: files\n \r\t# x\n", nil},
		"other lines with actions":        {"passwd: files\ngroup: files\nhosts: files mdns4_minimal [NOTFOUND=return] dns [!UNAVAIL=continue] nis [TRYAGAIN=merge]\nnetgroup: nis\n", nil},
		"tab after the name":              {"passwd:\tfiles\ngroup\t:\tfiles systemd\n", nil},
	} {
		root := gsRoot(t, c.nss, c.paths...)
		if gs := ReadGroupSources(root, ""); gs.Refuse || gs.Detail != "" || len(gs.Digest) != 64 {
			t.Errorf("%s: %+v", name, gs)
		}
	}
}

// The stock forms of the distributions' nsswitch.conf and of every authselect
// profile in each combination of its features (collected from Debian 12 and
// 13, Ubuntu 24.04 and 26.04, Fedora 44 and 45, AlmaLinux 10): which pass the
// closed list of forms and why the others don't.
func TestGroupSourcesStockForms(t *testing.T) {
	for _, c := range []struct {
		name, group, passwd string
		pass                bool
	}{
		{"debian 12", "files", "files", true},
		{"debian 13, ubuntu, alma, fedora 45 stock", "files systemd", "files systemd", true},
		{"ubuntu desktop", "files systemd sss", "files systemd sss", true},
		{"fedora 44 stock, authselect local", "files [SUCCESS=merge] systemd", "files systemd", true},
		{"authselect local, group-merging", "files [SUCCESS=merge] systemd [SUCCESS=merge]", "files systemd", true},
		{"authselect sssd", "files sss systemd", "files sss systemd", true},
		{"authselect sssd, group-merging", "files [SUCCESS=merge] sss [SUCCESS=merge] systemd [SUCCESS=merge]", "files sss systemd", true},
		{"authselect sssd, with-tlog", "sss files systemd", "sss files systemd", false},
		{"authselect sssd, with-tlog, group-merging", "sss [SUCCESS=merge] files [SUCCESS=merge] systemd [SUCCESS=merge]", "sss files systemd", false},
		{"authselect with-altfiles", "files altfiles systemd", "files altfiles systemd", false},
		{"authselect nis", "files nis systemd", "files nis systemd", false},
		{"authselect winbind", "files winbind systemd", "files winbind systemd", false},
	} {
		nss := "passwd: " + c.passwd + "\ngroup: " + c.group + "\n"
		gs := ReadGroupSources(gsRoot(t, nss, stockServices...), "")
		if gs.Refuse == c.pass {
			t.Errorf("%s: %+v, pass=%v", c.name, gs, c.pass)
		}
	}
}

func TestGroupSourcesRefuse(t *testing.T) {
	const files = "passwd: files\n"
	type c struct {
		nss    string
		paths  []string
		detail string
	}
	cases := map[string]c{
		"ldap":                            {files + "group: files ldap\n", nil, "ldap"},
		"nis":                             {files + "group: nis\n", nil, "nis"},
		"compat":                          {files + "group: compat\n", nil, "compat"},
		"winbind":                         {files + "group: files winbind\n", nil, "winbind"},
		"a word with a byte":              {files + "group: files l\x01dap\n", nil, ""},
		"no group line":                   {files, nil, ""},
		"no passwd line":                  {"group: files\n", nil, ""},
		"group twice":                     {files + "group: files\ngroup: files\n", nil, ""},
		"empty group line":                {files + "group:\n", nil, ""},
		"unknown action":                  {files + "group: files [FOO=return]\n", nil, ""},
		"unknown action word":             {files + "group: files [SUCCESS=explode]\n", nil, ""},
		"unclosed action":                 {files + "group: files [SUCCESS=return\n", nil, ""},
		"empty action":                    {files + "group: files []\n", nil, ""},
		"action first":                    {files + "group: [SUCCESS=return] files\n", nil, ""},
		"initgroups ldap":                 {files + "group: files\ninitgroups: files ldap\n", nil, "ldap"},
		"initgroups action":               {files + "group: files\ninitgroups: files [X=return]\n", nil, ""},
		"initgroups sss":                  {files + "group: files\ninitgroups: files sss\n", []string{"/var/lib/sss/pipes/nss"}, "sss:/var/lib/sss/pipes/nss"},
		"initgroups systemd":              {files + "group: files\ninitgroups: files systemd\n", []string{"/etc/userdb/a.user"}, "systemd:/etc/userdb/a.user"},
		"passwd systemd first":            {"passwd: systemd files\ngroup: files\n", []string{"/etc/userdb/a.user"}, "systemd"},
		"passwd systemd first, no record": {"passwd: systemd files\ngroup: files\n", nil, "systemd"},
		"passwd sss first":                {"passwd: sss files\ngroup: files\n", nil, "sss"},
		"passwd success continue":         {"passwd: files [SUCCESS=continue]\ngroup: files\n", nil, ""},
		"passwd success merge":            {"passwd: files [SUCCESS=merge] systemd\ngroup: files\n", nil, ""},
		"passwd not-notfound":             {"passwd: files [!NOTFOUND=continue] systemd\ngroup: files\n", nil, ""},
		"passwd later word":               {"passwd: files ldap\ngroup: files\n", nil, "ldap"},
		"passwd later sss":                {"passwd: files sss\ngroup: files\n", []string{"/etc/sssd/sssd.conf"}, "sss:/etc/sssd/sssd.conf"},
		"passwd only systemd, record":     {"passwd: files systemd\ngroup: files\n", []string{"/run/userdb/b.group"}, "systemd:/run/userdb/b.group"},
		"sss sssd.conf":                   {files + "group: files sss\n", []string{"/etc/sssd/sssd.conf"}, "sss:/etc/sssd/sssd.conf"},
		"sss conf.d":                      {files + "group: files sss\n", []string{"/etc/sssd/conf.d/10.conf"}, "sss:/etc/sssd/conf.d/10.conf"},
		"sss cache":                       {files + "group: files sss\n", []string{"/var/lib/sss/mc/group"}, "sss:/var/lib/sss/mc/group"},
		"sss pipe":                        {files + "group: files sss\n", []string{"/var/lib/sss/pipes/nss"}, "sss:/var/lib/sss/pipes/nss"},
		"unknown service":                 {files + "group: files systemd\n", []string{"/run/systemd/userdb/io.example.Directory"}, "systemd:/run/systemd/userdb/io.example.Directory"},
		"unknown among stock":             {files + "group: files systemd\n", append([]string{"/run/systemd/userdb/io.example.A"}, stockServices...), "systemd:/run/systemd/userdb/io.example.A"},
		"nscd run":                        {files + "group: files\n", []string{"/run/nscd/socket"}, "nscd:/run/nscd/socket"},
		"nscd var run":                    {files + "group: files\n", []string{"/var/run/nscd/socket"}, "nscd:/var/run/nscd/socket"},
		"nsswitch is a folder":            {"", nil, ""},
		// glibc never joins lines, and ends the name at a space, a tab or a colon.
		"hidden group after a comment":      {files + "# old \\\ngroup: files ldap\n", nil, "ldap"},
		"hidden passwd after a comment":     {"group: files\n# old \\\npasswd: ldap files\n", nil, "ldap"},
		"hidden initgroups after a comment": {files + "group: files\n# old \\\ninitgroups: files ldap\n", nil, "ldap"},
		"trailing backslash":                {files + "group: files \\\n  systemd\n", nil, "?"},
		"group without a colon":             {files + "group files\ngroup ldap\n", nil, ""},
		"group ldap alone":                  {files + "group: files\ngroup ldap\n", nil, ""},
		"group ldap:x":                      {files + "group: files\ngroup ldap:x\n", nil, ""},
		"passwd ldap files":                 {"group: files\npasswd: files\npasswd ldap files\n", nil, ""},
		"initgroups ldap no colon":          {files + "group: files\ninitgroups ldap\n", nil, "ldap"},
		"tab then second group":             {files + "group: files\n\tgroup\tldap\n", nil, ""},
		"colon inside a word":               {files + "group: files ldap:x\n", nil, "ldap:x"},
		"hidden entry":                      {files + "group: files systemd\n", []string{"/run/systemd/userdb/.foo"}, "systemd:/run/systemd/userdb/.foo"},
		"comment in the middle is a word":   {files + "group: files # x\n", nil, "?"},
		"comment hiding a module":           {files + "group: files # ldap\n", nil, "?"},
		// A continue after a hit loses it (glibc ends with "not found"); a merge keeps it.
		"group files continue systemd":      {files + "group: files [SUCCESS=continue] systemd\n", nil, ""},
		"group files continue sss":          {files + "group: files [SUCCESS=continue] sss\n", nil, ""},
		"group files not-notfound continue": {files + "group: files [!NOTFOUND=continue] systemd\n", nil, ""},
		"group files lower-case continue":   {files + "group: files [success=continue] systemd\n", nil, ""},
		"initgroups files continue":         {files + "group: files\ninitgroups: files [SUCCESS=continue] systemd\n", nil, ""},
		"initgroups files not-notfound":     {files + "group: files\ninitgroups: files [!NOTFOUND=continue] systemd\n", nil, ""},
		// Closed list of forms (§11.4 "Group sources"): the only bracket is
		// [SUCCESS=merge], on group and initgroups; none on passwd.
		"group files notfound return":       {files + "group: files [NOTFOUND=return] systemd\n", nil, ""},
		"group later word action":           {files + "group: files systemd [!UNAVAIL=return]\n", nil, ""},
		"group notfound continue":           {files + "group: files [NOTFOUND=continue UNAVAIL=continue] systemd\n", nil, ""},
		"group success return":              {files + "group: files [SUCCESS=return] systemd\n", nil, ""},
		"group not-success merge":           {files + "group: files [!SUCCESS=merge] systemd\n", nil, ""},
		"group notfound merge":              {files + "group: files [NOTFOUND=merge] systemd\n", nil, ""},
		"group two clauses":                 {files + "group: files [SUCCESS=merge NOTFOUND=return] systemd\n", nil, ""},
		"group two clauses, merge twice":    {files + "group: files [SUCCESS=merge SUCCESS=merge] systemd\n", nil, ""},
		"group blanks in the bracket":       {files + "group: files [ SUCCESS=merge ] systemd\n", nil, ""},
		"group merge then continue":         {files + "group: files [SUCCESS=merge] [SUCCESS=continue] systemd\n", nil, ""},
		"group files twice":                 {files + "group: files files\n", nil, "files"},
		"group systemd twice":               {files + "group: files systemd systemd\n", nil, "systemd"},
		"group sss twice":                   {files + "group: files sss systemd sss\n", nil, "sss"},
		"group files twice with a merge":    {files + "group: files [SUCCESS=merge] systemd files\n", nil, "files"},
		"the merge-and-continue text":       {files + "group: files [SUCCESS=merge] files [SUCCESS=continue] systemd\n", nil, "files"},
		"initgroups notfound return":        {files + "group: files\ninitgroups: files [NOTFOUND=return] systemd\n", nil, ""},
		"initgroups two clauses":            {files + "group: files\ninitgroups: files [SUCCESS=merge UNAVAIL=return]\n", nil, ""},
		"initgroups systemd twice":          {files + "group: files\ninitgroups: files systemd systemd\n", nil, "systemd"},
		"passwd any bracket":                {"passwd: files [NOTFOUND=return] systemd\ngroup: files\n", nil, ""},
		"passwd bracket after systemd":      {"passwd: files systemd [!UNAVAIL=return]\ngroup: files\n", nil, ""},
		"passwd sss twice":                  {"passwd: files sss sss\ngroup: files\n", nil, "sss"},
		"passwd files twice":                {"passwd: files files\ngroup: files\n", nil, "files"},
		"empty initgroups line":             {files + "group: files\ninitgroups:\n", nil, ""},
		"empty initgroups line with blanks": {files + "group: files\ninitgroups: \t \n", nil, ""},
		// A last line with no newline that isn't a comment or blank.
		"last line without a newline":        {files + "group: files", nil, ""},
		"last line, a database, no newline":  {"group: files\npasswd: files", nil, ""},
		"last line, a name only, no newline": {files + "group: files\nhosts", nil, ""},
		"a text that crashes glibc 2.44":     {strings.Repeat(" ", 99) + "files\x00  vtprobe3:x  \ngroup:] \\\ngroup\n", nil, ""},
		// White space: any byte but a tab and 0x20-0x7e refuses outside a comment.
		"vertical tab before the name":   {files + "group: files\n\vgroup: files ldap\n", nil, ""},
		"form feed in the name":          {files + "group: files\ngroup\fldap\n", nil, ""},
		"carriage return after the name": {files + "group: files\ninitgroups\r: ldap\n", nil, ""},
		"carriage return, a CRLF file":   {"passwd: files\r\ngroup: files\r\n", nil, ""},
		"DEL":                            {files + "group: files\x7f\n", nil, ""},
		"a high byte":                    {files + "group: files \xc3\xa9\n", nil, ""},
		"NUL in a comment":               {files + "group: files\n# a\x00b\n", nil, ""},
		"NUL in a line":                  {files + "group: files\x00\n", nil, ""},
		"a control byte in another line": {files + "group: files\nhosts: files\x01\n", nil, ""},
		// files is the first word of the three lines.
		"group systemd first":      {files + "group: systemd [NOTFOUND=return] files\n", nil, "systemd"},
		"group sss first":          {files + "group: sss files\n", nil, "sss"},
		"initgroups systemd first": {files + "group: files\ninitgroups: systemd files\n", nil, "systemd"},
		// A bracket that doesn't parse on any line makes glibc reject the file.
		"hosts unknown action": {files + "group: files\nhosts: files [FOO=return] dns\n", nil, ""},
		"hosts unclosed":       {files + "group: files\nhosts: files [NOTFOUND=return\n", nil, ""},
		"hosts bracket first":  {files + "group: files\nhosts: [NOTFOUND=return] files\n", nil, ""},
		"hosts two in a row":   {files + "group: files\nhosts: files [NOTFOUND=return] [SUCCESS=return]\n", nil, ""},
		"group two in a row":   {files + "group: files [NOTFOUND=return] [SUCCESS=return]\n", nil, ""},
	}
	for _, d := range userdbFolders {
		for _, suf := range []string{".group", ".membership", ".user"} {
			cases["record "+d+suf] = c{files + "group: files systemd\n", []string{d + "/x" + suf}, "systemd:" + d + "/x" + suf}
		}
	}
	for name, c := range cases {
		root := gsRoot(t, c.nss, c.paths...)
		if name == "nsswitch is a folder" {
			os.Remove(filepath.Join(root, "etc/nsswitch.conf"))
			gsPut(t, root, "/etc/nsswitch.conf/", "")
		}
		gs := ReadGroupSources(root, "")
		if !gs.Refuse || gs.Detail != c.detail {
			t.Errorf("%s: %+v, want a refusal with %q", name, gs, c.detail)
		}
		if len(gs.Digest) != 64 {
			t.Errorf("%s: no digest %+v", name, gs)
		}
	}
	// A file that is not there.
	root := t.TempDir()
	if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "" {
		t.Errorf("no nsswitch.conf: %+v", gs)
	}
}

// A record or a folder that is not named by nsswitch.conf is not a refusal
// (the digest still covers it).
func TestGroupSourcesOnlyWhatIsNamedRefuses(t *testing.T) {
	root := gsRoot(t, "passwd: files\ngroup: files\n", "/etc/userdb/a.group", "/run/systemd/userdb/io.example.A",
		"/var/lib/sss/mc/group", "/etc/sssd/sssd.conf")
	if gs := ReadGroupSources(root, ""); gs.Refuse {
		t.Errorf("%+v", gs)
	}
}

// An error counts as present: only "doesn't exist" and "is empty" pass.
func TestGroupSourcesErrorsRefuse(t *testing.T) {
	// A path that is a file where a folder is read, and a folder where a file is.
	for name, c := range map[string]struct {
		nss, file, detail string
	}{
		"userdb folder":    {"passwd: files\ngroup: files systemd\n", "/etc/userdb", "systemd:/etc/userdb"},
		"run userdb":       {"passwd: files\ngroup: files systemd\n", "/run/systemd", "systemd:/run/systemd/userdb"},
		"sssd conf.d":      {"passwd: files\ngroup: files sss\n", "/etc/sssd/conf.d", "sss:/etc/sssd/conf.d"},
		"sss cache":        {"passwd: files\ngroup: files sss\n", "/var/lib/sss/mc", "sss:/var/lib/sss/mc"},
		"sss pipes parent": {"passwd: files\ngroup: files sss\n", "/var/lib/sss/pipes", "sss:/var/lib/sss/pipes/nss"},
		"nscd":             {"passwd: files\ngroup: files\n", "/run/nscd", "nscd:/run/nscd/socket"},
	} {
		root := gsRootBare(t, c.nss)
		gsPut(t, root, c.file, "x")
		if gs := ReadGroupSources(root, ""); !gs.Refuse || !strings.HasPrefix(gs.Detail, strings.Split(c.detail, "/")[0]) {
			t.Errorf("%s: %+v", name, gs)
		}
	}
	// An entry of /run/systemd/userdb/ that can't be identified.
	root := gsRoot(t, "passwd: files\ngroup: files systemd\n", stockServices...)
	defer func(old func(string) (os.FileInfo, error)) { lstatEntry = old }(lstatEntry)
	lstatEntry = func(p string) (os.FileInfo, error) {
		if strings.HasSuffix(p, "io.systemd.Home") {
			return nil, errors.New("denied")
		}
		return os.Lstat(p)
	}
	if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "systemd:/run/systemd/userdb" {
		t.Errorf("unidentified: %+v", gs)
	}
	// An unreadable folder, where the account is not root.
	if os.Getuid() != 0 {
		root = gsRoot(t, "passwd: files\ngroup: files systemd\n", "/etc/userdb/")
		os.Chmod(filepath.Join(root, "etc/userdb"), 0)
		defer os.Chmod(filepath.Join(root, "etc/userdb"), 0o755)
		if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "systemd:/etc/userdb" {
			t.Errorf("unreadable folder: %+v", gs)
		}
	}
}

func TestGroupSourcesDetailAlphabet(t *testing.T) {
	long := strings.Repeat("a", 120)
	root := gsRoot(t, "passwd: files\ngroup: files systemd\n", "/etc/userdb/"+long+".group", "/etc/userdb/b\x01c.group")
	gs := ReadGroupSources(root, "")
	if !gs.Refuse || len(gs.Detail) != MaxDetail || gs.Detail != SafeDetail(gs.Detail) {
		t.Errorf("%q", gs.Detail)
	}
}

// The digest covers what decides: an entry on the passing list that comes and
// goes keeps it; any other entry, a record, the content of nsswitch.conf and
// the presence of an sssd path or a nscd socket change it.
func TestGroupSourcesDigest(t *testing.T) {
	const nss = "passwd: files\ngroup: files systemd\n"
	base := ReadGroupSources(gsRoot(t, nss, stockServices...), "").Digest
	mk := func(extra ...string) string {
		return ReadGroupSources(gsRoot(t, nss, append(append([]string{}, stockServices...), extra...)...), "").Digest
	}
	if got := ReadGroupSources(gsRoot(t, nss), "").Digest; got != base {
		t.Error("the passing entries change the digest")
	}
	for _, s := range stockServices {
		root := gsRoot(t, nss, stockServices...)
		os.Remove(filepath.Join(root, s))
		if got := ReadGroupSources(root, "").Digest; got != base {
			t.Errorf("a passing entry gone: %s", s)
		}
	}
	for name, extra := range map[string]string{
		"an unlisted entry": "/run/systemd/userdb/io.example.A", "a record": "/etc/userdb/a.group",
		"a record in another folder": "/usr/lib/userdb/a.group", "sssd.conf": "/etc/sssd/sssd.conf",
		"conf.d": "/etc/sssd/conf.d/a", "cache": "/var/lib/sss/mc/group", "pipe": "/var/lib/sss/pipes/nss",
		"nscd": "/run/nscd/socket", "nscd in var": "/var/run/nscd/socket",
	} {
		if mk(extra) == base {
			t.Errorf("%s keeps the digest", name)
		}
	}
	// Names, not counts: two unlisted entries differ from one, and a rename does.
	a, b := mk("/run/systemd/userdb/io.example.A"), mk("/run/systemd/userdb/io.example.B")
	if a == b || mk("/run/systemd/userdb/io.example.A", "/run/systemd/userdb/io.example.B") == a {
		t.Error("the names of unlisted entries")
	}
	if mk("/etc/userdb/a.group") == mk("/etc/userdb/a.user") || mk("/etc/userdb/a.group") == mk("/run/userdb/a.group") {
		t.Error("the record names and folders")
	}
	// An empty folder is not a present path; a file with another suffix is no record.
	if mk("/etc/sssd/conf.d/", "/var/lib/sss/mc/", "/etc/userdb/a.txt") != base {
		t.Error("an empty folder or another suffix changes the digest")
	}
	// nsswitch.conf's content, a comment included.
	if ReadGroupSources(gsRoot(t, nss+"# x\n", stockServices...), "").Digest == base {
		t.Error("the content of nsswitch.conf")
	}
	// An entry that can't be identified.
	root := gsRoot(t, nss, stockServices...)
	defer func(old func(string) (os.FileInfo, error)) { lstatEntry = old }(lstatEntry)
	lstatEntry = func(p string) (os.FileInfo, error) { return nil, errors.New("denied") }
	if ReadGroupSources(root, "").Digest == base {
		t.Error("an entry that can't be identified")
	}
}

// The sources are read before and after a scan: a refusal before keeps the
// scan from running, one after and a change are not clear.
func TestGroupSourcesAround(t *testing.T) {
	root := gsRoot(t, "passwd: files\ngroup: files systemd\n")
	ran := 0
	gs, changed := aroundGroupSources(root, "", func() { ran++ })
	if gs.Refuse || changed || ran != 1 {
		t.Errorf("quiet: %+v %v %d", gs, changed, ran)
	}
	// An allowed entry appears: no change.
	gs, changed = aroundGroupSources(root, "", func() { gsPut(t, root, "/run/systemd/userdb/io.systemd.Home", "") })
	if gs.Refuse || changed {
		t.Errorf("an allowed entry: %+v %v", gs, changed)
	}
	// An unlisted entry appears while systemd is named: refused after.
	gs, changed = aroundGroupSources(root, "", func() { gsPut(t, root, "/run/systemd/userdb/io.example.A", "") })
	if !gs.Refuse || gs.Detail != "systemd:/run/systemd/userdb/io.example.A" {
		t.Errorf("an unlisted entry: %+v %v", gs, changed)
	}
	// Something that decides nothing appears: a change.
	root = gsRoot(t, "passwd: files\ngroup: files\n")
	gs, changed = aroundGroupSources(root, "", func() { gsPut(t, root, "/run/systemd/userdb/io.example.A", "") })
	if gs.Refuse || !changed {
		t.Errorf("an unlisted entry, systemd not named: %+v %v", gs, changed)
	}
	// nsswitch.conf rewritten to the same words with another comment.
	gs, changed = aroundGroupSources(root, "", func() { gsPut(t, root, "/etc/nsswitch.conf", "passwd: files\ngroup: files\n# x\n") })
	if gs.Refuse || !changed {
		t.Errorf("a rewrite: %+v %v", gs, changed)
	}
	// A refusal before: the scan does not run.
	root = gsRoot(t, "passwd: files\ngroup: ldap\n")
	ran = 0
	gs, _ = aroundGroupSources(root, "", func() { ran++ })
	if !gs.Refuse || ran != 0 {
		t.Errorf("refused before: %+v %d", gs, ran)
	}
}

// The held-groups scan: a refusal is groups_source naming the source, with no
// scan; a change during the scan is groups_source with nothing to name.
func TestGroupSourcesHeldGroupsScan(t *testing.T) {
	db := func(calls *int, mid func()) func(uint32) (uint32, []uint32, error) {
		return func(uint32) (uint32, []uint32, error) {
			*calls++
			if mid != nil {
				mid()
			}
			return 1000, []uint32{1000, 4, 27}, nil
		}
	}
	scan := func(root string, d func(uint32) (uint32, []uint32, error)) (string, string) {
		f := newFakeProc(t)
		return (&ProcGroups{GroupsRoot: root, Proc: f.root, DB: d, statOwner: f.statOwner, fstatOwner: f.fstatOwner}).Scan(context.Background(), 1000)
	}
	var calls int
	root := gsRoot(t, "passwd: files\ngroup: files sss\n", "/var/lib/sss/mc/group")
	if code, detail := scan(root, db(&calls, nil)); code != CodeGroupsSource || detail != "sss:/var/lib/sss/mc/group" || calls != 0 {
		t.Errorf("refused: %s %q %d", code, detail, calls)
	}
	root = gsRoot(t, "passwd: files\ngroup: files\n")
	if code, detail := scan(root, db(&calls, func() { gsPut(t, root, "/run/nscd/socket", "") })); code != CodeGroupsSource || detail != "nscd:/run/nscd/socket" {
		t.Errorf("refused after: %s %q", code, detail)
	}
	root = gsRoot(t, "passwd: files\ngroup: files\n")
	if code, detail := scan(root, db(&calls, func() { gsPut(t, root, "/run/systemd/userdb/io.example.A", "") })); code != CodeGroupsSource || detail != "" {
		t.Errorf("changed: %s %q", code, detail)
	}
}

// The subgid scan: a refusal gives its own reason, with the source in
// Detail and no getent; a change during the scan is "changed".
func TestGroupSourcesSubgidScan(t *testing.T) {
	if ScanReasonGroupsSource != "external:subgid_groups_source" {
		t.Errorf("the reason is %q", ScanReasonGroupsSource)
	}
	fx := newScanFx(t, "alice:100000:10\n")
	fx.sc.GroupsRoot = gsRoot(t, "passwd: files\ngroup: files sss\n", "/etc/sssd/sssd.conf")
	if v := fx.verdict(); v.Verdict != ScanUndecided || v.Reason != ScanReasonGroupsSource || fx.sc.Detail() != "sss:/etc/sssd/sssd.conf" || len(fx.calls) != 0 {
		t.Errorf("refused: %+v %q %v", v, fx.sc.Detail(), fx.calls)
	}
	fx = newScanFx(t, "alice:100000:10\n")
	fx.sc.GroupsRoot = gsRoot(t, "passwd: files\ngroup: files\n")
	fx.hook = func(int) { gsPut(t, fx.sc.GroupsRoot, "/run/nscd/socket", "") }
	if v := fx.verdict(); v.Verdict != ScanUndecided || v.Reason != ScanReasonGroupsSource || fx.sc.Detail() != "nscd:/run/nscd/socket" {
		t.Errorf("refused after: %+v %q", v, fx.sc.Detail())
	}
	fx = newScanFx(t, "alice:100000:10\n")
	fx.sc.GroupsRoot = gsRoot(t, "passwd: files\ngroup: files\n")
	fx.hook = func(int) { gsPut(t, fx.sc.GroupsRoot, "/run/systemd/userdb/io.example.A", "") }
	if v := fx.verdict(); v.Verdict != ScanUndecided || v.Reason != ScanReasonChanged {
		t.Errorf("changed: %+v", v)
	}
	fx = newScanFx(t, "alice:100000:10\n")
	fx.sc.GroupsRoot = gsRoot(t, "passwd: files\ngroup: files systemd\n", stockServices...)
	fx.hook = func(int) { gsPut(t, fx.sc.GroupsRoot, "/run/systemd/userdb/io.systemd.Home", "") }
	if v := fx.verdict(); v.Verdict != ScanClean {
		t.Errorf("an allowed entry: %+v", v)
	}
}

// A listed service must be a socket, except the two links, which may be a link
// to the Multiplexer in the same folder; anything else can't be identified.
func TestGroupSourcesEntryKind(t *testing.T) {
	const nss = "passwd: files\ngroup: files systemd\n"
	const d = "/run/systemd/userdb/"
	mk := func(name string, make func(path string)) GroupSources {
		root := gsRoot(t, nss)
		os.MkdirAll(filepath.Join(root, d), 0o755)
		make(filepath.Join(root, d, name))
		return ReadGroupSources(root, "")
	}
	file := func(p string) { os.WriteFile(p, nil, 0o644) }
	sock := func(p string) { unix.Mknod(p, unix.S_IFSOCK|0o644, 0) }
	link := func(to string) func(string) { return func(p string) { os.Symlink(to, p) } }
	for name, c := range map[string]struct {
		entry string
		make  func(string)
		pass  bool
	}{
		"socket":                       {"io.systemd.Home", sock, true},
		"regular file":                 {"io.systemd.Home", file, false},
		"folder":                       {"io.systemd.Machine", func(p string) { os.Mkdir(p, 0o755) }, false},
		"link instead of a socket":     {"io.systemd.Home", link("io.systemd.Multiplexer"), false},
		"DropIn socket":                {"io.systemd.DropIn", sock, true},
		"DropIn link":                  {"io.systemd.DropIn", link("io.systemd.Multiplexer"), true},
		"NSS link absolute":            {"io.systemd.NameServiceSwitch", link("/run/systemd/userdb/io.systemd.Multiplexer"), true},
		"DropIn link elsewhere":        {"io.systemd.DropIn", link("/tmp/x"), false},
		"DropIn link to another entry": {"io.systemd.DropIn", link("io.systemd.Home"), false},
		"DropIn regular file":          {"io.systemd.DropIn", file, false},
	} {
		gs := mk(c.entry, c.make)
		if gs.Refuse == c.pass || !c.pass && gs.Detail != "systemd:/run/systemd/userdb" {
			t.Errorf("%s: %+v", name, gs)
		}
	}
	// A link whose target can't be read is not identified.
	root := gsRoot(t, nss, "/run/systemd/userdb/io.systemd.DropIn")
	defer func(old func(string) (string, error)) { readlinkEntry = old }(readlinkEntry)
	readlinkEntry = func(string) (string, error) { return "", errors.New("denied") }
	if gs := ReadGroupSources(root, ""); !gs.Refuse {
		t.Errorf("unreadable link: %+v", gs)
	}
}

// With VETTID_TEST_REAL_ROOT=1 (as root) the rule reads the real system and
// prints "REAL-ROOT pass", or the refusal and its detail: a check that a stock
// install passes. It fails on a refusal.
func TestGroupSourcesRealRoot(t *testing.T) {
	if os.Getenv("VETTID_TEST_REAL_ROOT") != "1" {
		t.Skip("set VETTID_TEST_REAL_ROOT=1 (as root, on a real system)")
	}
	gs := ReadGroupSources("", "")
	if gs.Refuse {
		t.Fatalf("REAL-ROOT refuse detail=%q", gs.Detail)
	}
	t.Log("REAL-ROOT pass")
}

// A file over the limit is not read: it refuses.
func TestGroupSourcesNsswitchTooLong(t *testing.T) {
	root := gsRoot(t, "passwd: files\ngroup: files\n# "+strings.Repeat("x", maxNsswitch))
	if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "" {
		t.Errorf("%+v", gs)
	}
}

// A folder that can't be read and one that is absent are not the same digest
// (the "?" of the record lines), whatever nsswitch.conf names.
func TestGroupSourcesDigestOfAnError(t *testing.T) {
	const nss = "passwd: files\ngroup: files\n"
	a := ReadGroupSources(gsRoot(t, nss), "").Digest
	b := gsRoot(t, nss)
	gsPut(t, b, "/etc/userdb", "x") // a file where a folder is read
	if got := ReadGroupSources(b, ""); got.Refuse || got.Digest == a {
		t.Errorf("%+v", got)
	}
}

// A FIFO where a file or a folder is read is an error, never a hang.
func TestGroupSourcesFifoDoesNotHang(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, "etc"), 0o755)
		if err := unix.Mkfifo(filepath.Join(root, "etc/nsswitch.conf"), 0o644); err != nil {
			t.Error(err)
			return
		}
		if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "" {
			t.Errorf("nsswitch.conf as a FIFO: %+v", gs)
		}
		root = gsRoot(t, "passwd: files\ngroup: files systemd\n")
		if err := unix.Mkfifo(filepath.Join(root, "etc/userdb"), 0o644); err != nil {
			t.Error(err)
			return
		}
		if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "systemd:/etc/userdb" {
			t.Errorf("a folder as a FIFO: %+v", gs)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the read hung on a FIFO")
	}
}

// A folder with more entries than the limit is an error (listed in batches).
func TestGroupSourcesTooManyEntries(t *testing.T) {
	defer func(old int) { maxGroupEntries = old }(maxGroupEntries)
	maxGroupEntries = 600 // more than two batches
	root := gsRoot(t, "passwd: files\ngroup: files systemd\n")
	for i := 0; i < 600; i++ {
		gsPut(t, root, fmt.Sprintf("/etc/userdb/n%d.txt", i), "")
	}
	if gs := ReadGroupSources(root, ""); gs.Refuse {
		t.Errorf("at the limit: %+v", gs)
	}
	gsPut(t, root, "/etc/userdb/last.txt", "")
	if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "systemd:/etc/userdb" {
		t.Errorf("over the limit: %+v", gs)
	}
}

// homed's identities (§11.4, "Group sources"): a *.identity record refuses
// when systemd is named; an empty or absent folder passes; the digest has it.
func TestGroupSourcesHomed(t *testing.T) {
	const nss = "passwd: files\ngroup: files systemd\n"
	root := gsRoot(t, nss, "/var/lib/systemd/home/")
	base := ReadGroupSources(root, "")
	if base.Refuse {
		t.Errorf("empty: %+v", base)
	}
	gsPut(t, root, "/var/lib/systemd/home/alice.home", "")
	gsPut(t, root, "/var/lib/systemd/home/alice.identity.bak", "")
	if gs := ReadGroupSources(root, ""); gs.Refuse || gs.Digest != base.Digest {
		t.Errorf("another name: %+v", gs)
	}
	gsPut(t, root, "/var/lib/systemd/home/alice.identity", "")
	if gs := ReadGroupSources(root, ""); !gs.Refuse || gs.Detail != "systemd:/var/lib/systemd/home/alice.identity" {
		t.Errorf("an identity: %+v", gs)
	}
	root = gsRoot(t, "passwd: files\ngroup: files\n", "/var/lib/systemd/home/alice.identity")
	if gs := ReadGroupSources(root, ""); gs.Refuse || gs.Digest == ReadGroupSources(gsRoot(t, "passwd: files\ngroup: files\n"), "").Digest {
		t.Errorf("not named, but in the digest: %+v", gs)
	}
}

// The kept subgid answer is bound to the group sources too: a second call
// that finds them changed is "changed", and a refusal is carried on by the
// policy part.
func TestGroupSourcesKeptSubgidAnswer(t *testing.T) {
	fx := newScanFx(t, "alice:100000:10\n")
	if v := fx.verdict(); v.Verdict != ScanClean {
		t.Fatalf("%+v", v)
	}
	if v := fx.verdict(); v.Verdict != ScanClean {
		t.Errorf("unchanged: %+v", v)
	}
	gsPut(t, fx.sc.GroupsRoot, "/run/systemd/userdb/io.example.A", "") // decides nothing here, but changes the digest
	if v := fx.verdict(); v != UndecidedScan(ScanReasonChanged) {
		t.Errorf("only the group sources changed: %+v", v)
	}
	// The policy part: the kept clean answer, the sources now refusing.
	fx = newScanFx(t, "alice:100000:10\n")
	root := t.TempDir()
	in := InputsUnder(root)
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte("passwd: files\ngroup: files\n"), 0o644)
	fx.sc.GroupsRoot = root
	check := UnbuiltPolicyScan(in, fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, fx.sc)
	if p := check(context.Background()); p.Scan.Verdict != ScanClean {
		t.Fatalf("%+v", p.Scan)
	}
	os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte("passwd: files\ngroup: files ldap\n"), 0o644)
	p := check(context.Background())
	if p.Scan.Verdict == ScanClean || p.GroupSrc != "" {
		t.Errorf("a clean answer over a refusal, or a digest recorded from one: %+v", p.Scan)
	}
}

// The policy part's own reading of the group sources decides over a clean
// scan: whatever the scanner read, a refusal at the policy part is carried on.
func TestGroupSourcesRefusalCarriedOnByThePolicyPart(t *testing.T) {
	fx := newScanFx(t, "alice:100000:10\n") // the scanner reads a passing root
	in := InputsUnder(t.TempDir())
	in.Root = gsRoot(t, "passwd: files\ngroup: files ldap\n")
	p := UnbuiltPolicyScan(in, fx.sc.Subgid, fx.sc.Nsswitch, &fileSource{}, fx.sc)(context.Background())
	if p.Scan != UndecidedScan(ScanReasonGroupsSource) || !slicesHas(p.NotChecked, "subgid_groups_source") {
		t.Errorf("%+v %v", p.Scan, p.NotChecked)
	}
}

// The scanner honors the caller's whole reading of the group sources: its
// refusal answers at once and caches nothing, and the answer is clean only if
// the caller's digest, the scan's reading before and after all agree.
func TestGroupSourcesSubgidCallerReading(t *testing.T) {
	root := gsRoot(t, "passwd: files\ngroup: files\n")
	fx := newScanFx(t, "alice:100000:10\n")
	fx.sc.GroupsRoot = root
	a, b := fx.digests()
	ctx := context.Background()
	// A refusal in the caller's reading: groups_source, the source in Detail,
	// no scan, nothing kept.
	refusing := ReadGroupSources(gsRoot(t, "passwd: files\ngroup: files ldap\n"), "")
	if v := fx.sc.VerdictWith(ctx, a, b, refusing); v != UndecidedScan(ScanReasonGroupsSource) || len(fx.calls) != 0 {
		t.Fatalf("refused: %+v %v", v, fx.calls)
	}
	// A first call whose digest is not the one the scan reads: changed.
	other := ReadGroupSources(gsRoot(t, "passwd: files\ngroup: files\n# another\n"), "")
	if v := fx.sc.VerdictWith(ctx, a, b, other); v != UndecidedScan(ScanReasonChanged) {
		t.Fatalf("a caller's digest that differs from the scan's: %+v", v)
	}
	// The same state read by the caller (nothing was kept by the refusal): clean
	// would need a fresh scanner, since the answer above is now kept.
	fx = newScanFx(t, "alice:100000:10\n")
	fx.sc.GroupsRoot = root
	a, b = fx.digests()
	mine := ReadGroupSources(root, "")
	if v := fx.sc.VerdictWith(ctx, a, b, mine); v.Verdict != ScanClean {
		t.Fatalf("all agree: %+v", v)
	}
	// A reuse with the same reading keeps the answer; with another it is changed.
	if v := fx.sc.VerdictWith(ctx, a, b, mine); v.Verdict != ScanClean {
		t.Errorf("reuse: %+v", v)
	}
	if v := fx.sc.VerdictWith(ctx, a, b, other); v != UndecidedScan(ScanReasonChanged) {
		t.Errorf("reuse with another reading: %+v", v)
	}
	// A refusal on a reuse is the refusal.
	if v := fx.sc.VerdictWith(ctx, a, b, refusing); v != UndecidedScan(ScanReasonGroupsSource) {
		t.Errorf("reuse with a refusal: %+v", v)
	}
}
