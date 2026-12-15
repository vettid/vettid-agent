package install

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

// A shell link (.lnk) as [MS-SHLLINK] defines it, with only what the
// Start menu's shortcuts need: the target by its item ID list and its
// local path (LinkInfo), a description, a working folder, the arguments, and
// the flag that has Windows ask for an administrator's consent when it
// is opened (RunAsUser).

// Link is one shortcut.
type Link struct {
	// Target is the program's absolute local path.
	Target string
	// IDList is Target as the shell's item ID list, its terminator
	// included (ILCreateFromPathW): the shell finds the target by it, and
	// does not resolve LinkInfo's path alone.
	IDList []byte
	// Args are its arguments, as one command line.
	Args string
	// Dir is the folder it starts in.
	Dir string
	// Description is the shortcut's comment.
	Description string
	// RunAs has Windows run it as an administrator.
	RunAs bool
}

// The header's link flags ([MS-SHLLINK] 2.1.1).
const (
	linkHasIDList     = 0x1
	linkHasLinkInfo   = 0x2
	linkHasName       = 0x4
	linkHasWorkingDir = 0x10
	linkHasArguments  = 0x20
	linkIsUnicode     = 0x80
	linkRunAsUser     = 0x2000

	linkHeaderSize = 0x4c
	// linkInfoHeaderSize is LinkInfo's header with the Unicode offsets.
	linkInfoHeaderSize = 0x24
	driveFixed         = 3
	swShowNormal       = 1
)

// linkCLSID is the shell link's class, 00021401-0000-0000-C000-000000000046.
var linkCLSID = []byte{0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}

var (
	errLinkString = errors.New("a shortcut's text is longer than 65535 UTF-16 units")
	errLinkIDList = errors.New("a shortcut's item ID list is missing or not terminated")
)

// Bytes is l as a .lnk file.
func (l Link) Bytes() ([]byte, error) {
	var b bytes.Buffer
	le := func(v any) { binary.Write(&b, binary.LittleEndian, v) }

	if len(l.IDList) < 2 || len(l.IDList) > 0xffff || l.IDList[len(l.IDList)-2] != 0 || l.IDList[len(l.IDList)-1] != 0 {
		return nil, errLinkIDList
	}
	flags := uint32(linkHasIDList | linkHasLinkInfo | linkHasName | linkHasWorkingDir | linkHasArguments | linkIsUnicode)
	if l.RunAs {
		flags |= linkRunAsUser
	}
	le(uint32(linkHeaderSize))
	b.Write(linkCLSID)
	le(flags)
	le(uint32(0))             // FileAttributes
	b.Write(make([]byte, 24)) // creation, access and write times
	le(uint32(0))             // FileSize
	le(int32(0))              // IconIndex
	le(uint32(swShowNormal))
	b.Write(make([]byte, 12)) // HotKey, Reserved1, Reserved2, Reserved3

	le(uint16(len(l.IDList)))
	b.Write(l.IDList)

	b.Write(linkInfo(l.Target))

	for _, s := range []string{l.Description, l.Dir, l.Args} {
		u := utf16.Encode([]rune(s))
		if len(u) > 0xffff {
			return nil, errLinkString
		}
		le(uint16(len(u)))
		le(u)
	}
	le(uint32(0)) // the ExtraData's terminal block
	return b.Bytes(), nil
}

// ansiPath is path with '?' for anything outside printable ASCII.
func ansiPath(path string) []byte {
	ansi := make([]byte, 0, len(path)+1)
	for _, r := range path {
		if r > 0x7e || r < 0x20 {
			r = '?'
		}
		ansi = append(ansi, byte(r))
	}
	return ansi
}

// linkInfo is the LinkInfo structure for a local path, with its ANSI and
// Unicode forms: the ANSI one has '?' for anything outside ASCII, and
// Windows reads the Unicode one.
func linkInfo(path string) []byte {
	ansi := append(ansiPath(path), 0)
	uni := utf16.Encode([]rune(path + "\x00"))

	// The volume: a fixed drive, no serial number, an empty label.
	volume := []byte{}
	volume = binary.LittleEndian.AppendUint32(volume, 0x11) // its size
	volume = binary.LittleEndian.AppendUint32(volume, driveFixed)
	volume = binary.LittleEndian.AppendUint32(volume, 0)    // serial number
	volume = binary.LittleEndian.AppendUint32(volume, 0x10) // label's offset
	volume = append(volume, 0)

	volumeOff := uint32(linkInfoHeaderSize)
	baseOff := volumeOff + uint32(len(volume))
	suffixOff := baseOff + uint32(len(ansi))
	baseUniOff := suffixOff + 1
	suffixUniOff := baseUniOff + uint32(2*len(uni))
	size := suffixUniOff + 2

	var b bytes.Buffer
	le := func(v any) { binary.Write(&b, binary.LittleEndian, v) }
	le(size)
	le(uint32(linkInfoHeaderSize))
	le(uint32(1)) // VolumeIDAndLocalBasePath
	le(volumeOff)
	le(baseOff)
	le(uint32(0)) // no network location
	le(suffixOff)
	le(baseUniOff)
	le(suffixUniOff)
	b.Write(volume)
	b.Write(ansi)
	b.WriteByte(0) // the path's suffix, empty
	le(uni)
	le(uint16(0)) // the Unicode suffix, empty
	return b.Bytes()
}

// errLinkShape: a file is not a link in the shape Bytes writes.
var errLinkShape = errors.New("not a shortcut as the installer writes it")

// parseLink reads a link in the shape Bytes writes, and refuses (never
// panics on) anything else: a link another program wrote is put back.
func parseLink(b []byte) (Link, error) {
	var l Link
	bad := func() (Link, error) { return Link{}, errLinkShape }
	u32 := func(off int) (uint32, bool) {
		if off < 0 || off+4 > len(b) {
			return 0, false
		}
		return binary.LittleEndian.Uint32(b[off:]), true
	}
	u16 := func(off int) (uint16, bool) {
		if off < 0 || off+2 > len(b) {
			return 0, false
		}
		return binary.LittleEndian.Uint16(b[off:]), true
	}
	if len(b) < linkHeaderSize || binary.LittleEndian.Uint32(b) != linkHeaderSize || !bytes.Equal(b[4:20], linkCLSID) {
		return bad()
	}
	flags := binary.LittleEndian.Uint32(b[20:])
	want := uint32(linkHasIDList | linkHasLinkInfo | linkHasName | linkHasWorkingDir | linkHasArguments | linkIsUnicode)
	if flags&^linkRunAsUser != want || binary.LittleEndian.Uint32(b[60:]) != swShowNormal {
		return bad()
	}
	l.RunAs = flags&linkRunAsUser != 0
	off := linkHeaderSize
	n, ok := u16(off)
	if !ok || n < 2 || off+2+int(n) > len(b) {
		return bad()
	}
	l.IDList = append([]byte(nil), b[off+2:off+2+int(n)]...)
	off += 2 + int(n)

	// LinkInfo, with its Unicode path.
	size, ok := u32(off)
	if !ok || size < linkInfoHeaderSize || int(size) > len(b)-off {
		return bad()
	}
	info := b[off : off+int(size)]
	if binary.LittleEndian.Uint32(info[4:]) < linkInfoHeaderSize || binary.LittleEndian.Uint32(info[8:])&1 == 0 {
		return bad()
	}
	baseUni := int(binary.LittleEndian.Uint32(info[28:]))
	var u []uint16
	for i := baseUni; ; i += 2 {
		if i < linkInfoHeaderSize || i+2 > len(info) {
			return bad()
		}
		c := binary.LittleEndian.Uint16(info[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	l.Target = string(utf16.Decode(u))
	off += int(size)

	read := func() (string, bool) {
		n, ok := u16(off)
		if !ok || off+2+2*int(n) > len(b) {
			return "", false
		}
		s := make([]uint16, n)
		for i := range s {
			s[i] = binary.LittleEndian.Uint16(b[off+2+2*i:])
		}
		off += 2 + 2*int(n)
		return string(utf16.Decode(s)), true
	}
	for _, f := range []*string{&l.Description, &l.Dir, &l.Args} {
		s, ok := read()
		if !ok {
			return bad()
		}
		*f = s
	}
	if end, ok := u32(off); !ok || end != 0 || off+4 != len(b) {
		return bad()
	}
	return l, nil
}

// sameLink: a and b do the same, whatever their item ID lists (which
// carry the target file's size and times, so change when it is
// replaced).
func sameLink(a, b Link) bool {
	return a.Target == b.Target && a.Args == b.Args && a.Dir == b.Dir && a.Description == b.Description && a.RunAs == b.RunAs
}
