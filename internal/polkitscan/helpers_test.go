package polkitscan

import (
	"sort"
	"strings"
)

type memFile struct {
	data []byte
	err  error
}

// memSource is a Source in memory: dirs[dir][name].
type memSource struct {
	dirs     map[string]map[string]memFile
	dirErr   map[string]error
	checkErr map[string]error // what Check says of a folder, after its files are read
}

func newMem() *memSource {
	return &memSource{dirs: map[string]map[string]memFile{}, dirErr: map[string]error{}, checkErr: map[string]error{}}
}

func (m *memSource) put(dir, name, text string) *memSource {
	if m.dirs[dir] == nil {
		m.dirs[dir] = map[string]memFile{}
	}
	m.dirs[dir][name] = memFile{data: []byte(text)}
	return m
}

func (m *memSource) putErr(dir, name string, err error) *memSource {
	if m.dirs[dir] == nil {
		m.dirs[dir] = map[string]memFile{}
	}
	m.dirs[dir][name] = memFile{err: err}
	return m
}

type memFolder struct {
	m   *memSource
	dir string
}

func (m *memSource) OpenDir(dir string) (Folder, error) {
	if err := m.dirErr[dir]; err != nil {
		return nil, err
	}
	if _, ok := m.dirs[dir]; !ok {
		return nil, ErrAbsent
	}
	return memFolder{m, dir}, nil
}

func (f memFolder) Names() ([]string, error) {
	var names []string
	for n := range f.m.dirs[f.dir] {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func (f memFolder) Close() error { return nil }

func (f memFolder) Check() error { return f.m.checkErr[f.dir] }

func (f memFolder) ReadFile(name string, max int) ([]byte, error) {
	fl, ok := f.m.dirs[f.dir][name]
	if !ok {
		return nil, ErrAbsent
	}
	if fl.err != nil {
		return nil, fl.err
	}
	if len(fl.data) > max {
		return nil, ErrTooLarge
	}
	return fl.data, nil
}

// rule wraps a body as one addRule.
func rule(body string) string {
	return "polkit.addRule(function(action, subject) {\n" + body + "\n});\n"
}

func admin(body string) string {
	return "polkit.addAdminRule(function(action, subject) {\n" + body + "\n});\n"
}

var etc, usr = "/etc/polkit-1/rules.d", "/usr/share/polkit-1/rules.d"

func lines(s ...string) string { return strings.Join(s, "\n") }
