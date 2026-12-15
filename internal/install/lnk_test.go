package install

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

// parseLink reads back what Link.Bytes writes, by [MS-SHLLINK]'s
// offsets, independently of the writer's code.
func parseLink(b []byte) (Link, error) {
	var l Link
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	u16 := func(off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
	if len(b) < linkHeaderSize || u32(0) != linkHeaderSize || !bytes.Equal(b[4:20], linkCLSID) {
		return l, errors.New("not a shell link header")
	}
	flags := u32(20)
	l.RunAs = flags&linkRunAsUser != 0
	if u32(60) != swShowNormal {
		return l, errors.New("ShowCommand is not SW_SHOWNORMAL")
	}
	off := linkHeaderSize
	if flags&linkHasIDList == 0 {
		return l, errors.New("no item ID list")
	}
	n := int(u16(off))
	l.IDList = b[off+2 : off+2+n]
	off += 2 + n
	if flags&linkHasLinkInfo == 0 {
		return l, errors.New("no LinkInfo")
	}
	info := b[off:]
	size := int(binary.LittleEndian.Uint32(info))
	if binary.LittleEndian.Uint32(info[4:]) < linkInfoHeaderSize {
		return l, errors.New("LinkInfo has no Unicode path")
	}
	baseUni := int(binary.LittleEndian.Uint32(info[28:]))
	var u []uint16
	for i := baseUni; ; i += 2 {
		c := binary.LittleEndian.Uint16(info[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	l.Target = string(utf16.Decode(u))
	// The ANSI path must agree where it can.
	base := int(binary.LittleEndian.Uint32(info[16:]))
	ansi := info[base:]
	ansi = ansi[:bytes.IndexByte(ansi, 0)]
	if len(ansi) != len([]rune(l.Target)) {
		return l, errors.New("the ANSI path's length differs")
	}
	off += size
	if flags&linkIsUnicode == 0 {
		return l, errors.New("not Unicode")
	}
	read := func() string {
		n := int(u16(off))
		off += 2
		s := make([]uint16, n)
		for i := range s {
			s[i] = u16(off + 2*i)
		}
		off += 2 * n
		return string(utf16.Decode(s))
	}
	if flags&linkHasName != 0 {
		l.Description = read()
	}
	if flags&linkHasWorkingDir != 0 {
		l.Dir = read()
	}
	if flags&linkHasArguments != 0 {
		l.Args = read()
	}
	if off+4 != len(b) || u32(off) != 0 {
		return l, errors.New("no terminal block where the strings end")
	}
	return l, nil
}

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
