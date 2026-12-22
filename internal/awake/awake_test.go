package awake

import (
	"testing"
	"time"
)

// TestNow: readings are taken and move forward with the time.
func TestNow(t *testing.T) {
	a, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	b, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	if d := b - a; d < 20*time.Millisecond || d > 5*time.Second {
		t.Errorf("moved %v over a 20 ms sleep", d)
	}
}
