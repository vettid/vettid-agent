//go:build windows

package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows/svc"
)

// The service puts runs under the separate-account rules before anything
// else: here the self-check refuses (a test isn't the service), and the
// rules are already set.
func TestServiceSetsServiceRules(t *testing.T) {
	oldRules, oldLog := useServiceRules, openEventLog
	t.Cleanup(func() { useServiceRules, openEventLog = oldRules, oldLog })
	set := false
	useServiceRules = func() { set = true }
	openEventLog = func(string) (eventSink, func() error, error) {
		return nil, nil, errors.New("no event log in this test")
	}
	st := make(chan svc.Status, 8)
	_, code := (&winService{name: "rules-test"}).Execute(nil, make(chan svc.ChangeRequest), st)
	if code == 0 {
		t.Fatal("the service started in a test")
	}
	if !set {
		t.Fatal("the service didn't set the separate-account rules")
	}
}
