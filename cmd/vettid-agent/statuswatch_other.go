//go:build !linux

package main

import "io"

// statusPolicyWatch is the elevated status's look at the policy check's watch
// units, which Linux has only.
func statusPolicyWatch(stdout, stderr io.Writer) int { return 0 }

// statusPolicyReq is the elevated status's look at the policy check's part,
// which Linux has only.
func statusPolicyReq(n string, stdout io.Writer) int { return 0 }
