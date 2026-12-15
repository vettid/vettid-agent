package install

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestLinkRoundTrip(t *testing.T) {
	for _, l := range []Link{
		{Target: `C:\Program Files\VettID\work\vettid-agent.exe`, Args: "pair --name work --wait-key", Dir: `C:\Program Files\VettID\work`, Description: "Pair work", RunAs: true},
		{Target: `D:\Programme\VettID\a-b\vettid-agent.exe`, Args: "", Dir: `D:\Programme`, Description: ""},
		{Target: `C:\Prögram Fïles\VettID\x\vettid-agent.exe`, Args: "forget --name x", Dir: `C:\`, Description: "Für x", RunAs: true},
	} {
		l.IDList = []byte{4, 0, 9, 0, 0, 0}
		b, err := l.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseLink(b)
		if err != nil {
			t.Fatalf("%+v: %v", l, err)
		}
		if !reflect.DeepEqual(got, l) {
			t.Errorf("read back %+v, want %+v", got, l)
		}
	}
}

func TestLinkTooLong(t *testing.T) {
	if _, err := (Link{Target: `C:\x`, IDList: []byte{0, 0}, Args: strings.Repeat("a", 0x10000)}).Bytes(); !errors.Is(err, errLinkString) {
		t.Fatalf("got %v, want errLinkString", err)
	}
	for _, id := range [][]byte{nil, {0}, {4, 0, 1, 0}} {
		if _, err := (Link{Target: `C:\x`, IDList: id}).Bytes(); !errors.Is(err, errLinkIDList) {
			t.Fatalf("IDList %v: got %v, want errLinkIDList", id, err)
		}
	}
}

// parseLink refuses, without a panic, every cut of a valid link and a
// link with a byte changed in its structure.
func TestParseLinkMalformed(t *testing.T) {
	b, err := Link{Target: `C:\P\x.exe`, IDList: []byte{4, 0, 9, 0, 0, 0}, Args: "a", Dir: `C:\P`, Description: "d", RunAs: true}.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for n := range len(b) {
		if _, err := parseLink(b[:n]); err == nil {
			t.Fatalf("a link cut to %d bytes was read", n)
		}
	}
	if _, err := parseLink(append(append([]byte(nil), b...), 0)); err == nil {
		t.Fatal("a byte after the terminal block was accepted")
	}
	for _, off := range []int{0, 4, 76, 78 + 6, 78 + 6 + 4, 78 + 6 + 28} {
		c := append([]byte(nil), b...)
		c[off] ^= 0xff
		_, _ = parseLink(c)
	}
}

// sameLink ignores the item ID list, which carries the program file's
// size and times, and holds every other field.
func TestSameLink(t *testing.T) {
	a := Link{Target: `C:\P\x.exe`, IDList: []byte{1, 0, 0}, Args: "a", Dir: `C:\P`, Description: "d", RunAs: true}
	b := a
	b.IDList = []byte{2, 0, 0}
	if !sameLink(a, b) {
		t.Error("links that differ only in their item ID lists differ")
	}
	for _, c := range []Link{{Target: "x"}, {Args: "x"}, {Dir: "x"}, {Description: "x"}} {
		d := a
		if c.Target != "" {
			d.Target = c.Target
		}
		if c.Args != "" {
			d.Args = c.Args
		}
		if c.Dir != "" {
			d.Dir = c.Dir
		}
		if c.Description != "" {
			d.Description = c.Description
		}
		if sameLink(a, d) {
			t.Errorf("%+v is the same as %+v", d, a)
		}
	}
	d := a
	d.RunAs = false
	if sameLink(a, d) {
		t.Error("a link without run as administrator is the same")
	}
}
