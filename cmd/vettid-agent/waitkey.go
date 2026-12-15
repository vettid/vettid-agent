package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
)

// waitStdin is what waitKey reads (a test seam).
var waitStdin io.Reader = os.Stdin

// waitKeyUsage is the --wait-key flag's help.
const waitKeyUsage = "with --name: wait for Enter before exiting, so a window opened for this command stays open (the Start menu's shortcuts give it)"

// waitKey, for --wait-key, asks for Enter and waits for it (or for the
// end of standard input), so that the window Windows opened for a Start
// menu shortcut stays open until its text is read. (chosen; not in the
// spec)
func waitKey(stderr io.Writer) {
	fmt.Fprint(stderr, "Press Enter to close this window.")
	bufio.NewReader(waitStdin).ReadString('\n')
}
