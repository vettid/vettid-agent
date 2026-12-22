//go:build !linux && !darwin && !windows

package awake

import "time"

func now() (time.Duration, error) { return 0, ErrNoClock }
