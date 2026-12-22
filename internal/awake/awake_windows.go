package awake

import "time"

// start anchors the readings: on Windows Go's monotonic clock counts the
// time asleep.
var start = time.Now()

func now() (time.Duration, error) { return time.Since(start), nil }
