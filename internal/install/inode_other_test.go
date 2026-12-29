//go:build !linux

package install

import "io/fs"

func inode(st fs.FileInfo) uint64 { return uint64(st.ModTime().UnixNano()) }

func fileUID(st fs.FileInfo) (uint32, bool) { return 0, false }
