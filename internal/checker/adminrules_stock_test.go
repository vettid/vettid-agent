package checker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/polkitscan"
)

// Every stock rules file of the six desktops of the real pass
// (internal/polkitscan/testdata/stock/SOURCE.md) completes as the field says
// it may in a clear part: none, a proved grant, or an undecided about the
// file's content. This reads the scan's own answer per file against
// clearUndecidedReasons, so a reason the scan gains, or one dropped from the
// list, shows here (polkitscan keeps its own copy of the 20 content reasons).
func TestStockDesktopsStandInClear(t *testing.T) {
	root := filepath.Join("..", "polkitscan", "testdata", "stock")
	n := 0
	for _, dist := range []string{"ubuntu-26.04", "fedora-44", "fedora-45", "almalinux-10", "debian-13", "ubuntu-24.04"} {
		err := filepath.Walk(filepath.Join(root, dist), func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() || !strings.HasSuffix(p, ".rules") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			n++
			v, r := polkitscan.ScanFile(fi.Name(), b)
			if f := RulesFrom(v, r); !f.StandsInClear() || !f.Completed() {
				t.Errorf("%s: %s (%s) does not stand in a clear part", p, v, r)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 100 {
		t.Errorf("only %d files", n)
	}
}
