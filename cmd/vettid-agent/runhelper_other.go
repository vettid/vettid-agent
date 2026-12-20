//go:build !linux

package main

import (
	"fmt"
	"io"
)

func runRunHelper(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent runhelper: the run helper is built for Linux only")
	return 2
}

func runRunLauncher(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent run-launcher: built for Linux only")
	return 2
}

func runRunKeySweep(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent run-keysweep: built for Linux only")
	return 2
}

func runChecker(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent checker: the checker is built for Linux only")
	return 2
}

func runPolicyCheck(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent policycheck: the policy check is built for Linux only")
	return 2
}
