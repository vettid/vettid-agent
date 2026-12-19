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
	dirs   map[string]map[string]memFile
	dirErr map[string]error
}

func newMem() *memSource {
	return &memSource{dirs: map[string]map[string]memFile{}, dirErr: map[string]error{}}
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

func (m *memSource) ReadDir(dir string) ([]string, error) {
	if err := m.dirErr[dir]; err != nil {
		return nil, err
	}
	d, ok := m.dirs[dir]
	if !ok {
		return nil, ErrAbsent
	}
	var names []string
	for n := range d {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

func (m *memSource) ReadFile(dir, name string, max int) ([]byte, error) {
	f, ok := m.dirs[dir][name]
	if !ok {
		return nil, ErrAbsent
	}
	if f.err != nil {
		return nil, f.err
	}
	if len(f.data) > max {
		return nil, ErrTooLarge
	}
	return f.data, nil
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
