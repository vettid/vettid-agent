//go:build linux

package main

import "github.com/vettid/vettid-agent/internal/admincheck"

// dropSudoTicket removes the invoking member's sudo time stamp (AGENT-LINUX-RUNTIME
// §11.5), when the elevated pair, forget and status start and before they
// exit. A best effort: a failure changes nothing for the command.
func dropSudoTicket() { _ = admincheck.DropInvokerTicket() }
