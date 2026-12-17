//go:build windows && runtest

package main

import (
	"testing"
	"time"
)

// A test run's time limit is what it asks for, below testRunTimeout;
// none, a negative one, or more is testRunTimeout.
func TestTestRunTimeoutOf(t *testing.T) {
	for _, c := range []struct {
		seconds int
		want    time.Duration
	}{
		{0, testRunTimeout},
		{-5, testRunTimeout},
		{3, 3 * time.Second},
		{int(testRunTimeout/time.Second) - 1, testRunTimeout - time.Second},
		{int(testRunTimeout / time.Second), testRunTimeout},
		{1 << 40, testRunTimeout},
	} {
		if got := testRunTimeoutOf(c.seconds); got != c.want {
			t.Errorf("%d seconds: %v, want %v", c.seconds, got, c.want)
		}
	}
}
