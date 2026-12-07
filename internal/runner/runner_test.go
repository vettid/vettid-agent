package runner

import (
	"regexp"
	"testing"
)

func TestName(t *testing.T) {
	re := regexp.MustCompile(`^vtdr-[0-9a-f]{8}-[12]$`)
	for slot := 1; slot <= Slots; slot++ {
		got, err := Name("work", slot)
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(got) || len(got) != 15 {
			t.Errorf("Name(work, %d) = %q", slot, got)
		}
	}
	a, _ := Name("work", 1)
	b, _ := Name("work", 2)
	c, _ := Name("home", 1)
	if a == b || a == c {
		t.Errorf("names collide: %q %q %q", a, b, c)
	}
	// SHA-256("work") starts 00e13ed7… (fixed: the name must not change
	// between releases, or an upgrade would lose its runners).
	if a != "vtdr-00e13ed7-1" {
		t.Errorf("Name(work, 1) = %q, want vtdr-00e13ed7-1", a)
	}
	for _, bad := range []struct {
		n    string
		slot int
	}{{"work", 0}, {"work", 3}, {"Work", 1}, {"", 1}, {"a/b", 1}} {
		if _, err := Name(bad.n, bad.slot); err == nil {
			t.Errorf("Name(%q, %d) accepted", bad.n, bad.slot)
		}
	}
}
