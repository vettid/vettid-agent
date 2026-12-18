//go:build !linux

package main

// dropSudoTicket is Linux's (sudo's time stamps).
func dropSudoTicket() {}
