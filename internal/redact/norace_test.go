//go:build !race

package redact

// raceOn says the race detector is on: allocation counts then differ.
const raceOn = false
