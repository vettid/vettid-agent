package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
)

const shareUsage = `Usage: vettid-agent share --name NAME [--write] FOLDER
       vettid-agent share --name NAME --remove FOLDER

Gives the run accounts of a pairing whose connector runs as a service
access to FOLDER, so that a run may start in it, or takes that access
away. It needs an administrator. A share is read-only unless --write is
given; a run may start in the folder only if the member also lists it for
the item on the phone. FOLDER is the folder's full path (such as
C:\Projects\app); a link, a network folder, a drive's root, the
connector's own folders and Windows' own folders (the Windows and
Program Files folders, anything inside or above them, ProgramData and
the Users folder) can't be shared. Windows only.

Flags:
`

func runShare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of a pairing whose connector runs as a service (needs an administrator)")
	write := fs.Bool("write", false, "let runs change what is in the folder (without it, read-only)")
	remove := fs.Bool("remove", false, "take the run accounts' access to the folder away")
	fs.Usage = func() {
		fmt.Fprint(stderr, shareUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *name == "" || fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if rc := onlyName(fs, "share", *name, stderr, 1, "write", "remove"); rc != 0 {
		return rc
	}
	if *write && *remove {
		fmt.Fprintln(stderr, "vettid-agent share: --write and --remove can't be used together")
		return 2
	}
	return shareFolder(*name, fs.Arg(0), *write, *remove, stdout, stderr)
}
