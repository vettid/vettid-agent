//go:build !windows

package main

import "os"

// placeBundle gives the downloaded file at part the name final too, only
// if final is free (a hard link; the caller removes part after). For
// that instant the file has two names, and after a stop between the two
// steps until the part file is tidied; a download of the same bundle
// then finds it with two names, looks again for a short while (download)
// and otherwise answers it as another file. A name taken answers an
// error that is fs.ErrExist. On a disk without hard links (FAT, some
// network file systems) the link fails, and every download into that
// folder is answered bundle_missing.
func placeBundle(part, final string) error { return os.Link(part, final) }
