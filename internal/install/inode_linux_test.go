//go:build linux

package install

import (
	"io/fs"
	"syscall"
)

func inode(st fs.FileInfo) uint64 { return st.Sys().(*syscall.Stat_t).Ino }

func fileUID(st fs.FileInfo) (uint32, bool) { return st.Sys().(*syscall.Stat_t).Uid, true }
