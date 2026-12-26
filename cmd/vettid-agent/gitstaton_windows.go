//go:build windows && !runtest

package main

// gitStatEntries says the runners get their stat entries at the service's
// start (gitStatRunners); it follows the one switch of git transfers.
const gitStatEntries = gitTransfersOn
