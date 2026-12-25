// testgitonly names channel.OpTestGit: it builds only with the runtest
// tag (internal/runslots' TestSeamsOnlyWithTag).
package main

import "github.com/vettid/vettid-agent/internal/channel"

func main() { _ = channel.OpTestGit }
