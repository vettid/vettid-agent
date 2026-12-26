//go:build windows && runtest

package main

// gitStatEntries: the runtest build's test transfer (OpTestGit) runs git
// as a real run, so its runners get their stat entries.
const gitStatEntries = true
