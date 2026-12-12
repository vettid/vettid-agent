// testrunonly names channel.OpTestRun: it builds only with the runtest
// tag (runslots' TestSeamsOnlyWithTag).
package main

import "github.com/vettid/vettid-agent/internal/channel"

func main() { _ = channel.OpTestRun }
