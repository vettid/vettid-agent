//go:build windows && !runtest

package main

import "github.com/vettid/vettid-agent/internal/gittransfer"

// tweakTransfer changes nothing outside the runtest build.
func tweakTransfer(*gittransfer.Transfer) {}
