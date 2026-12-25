// localhttponly calls gittransfer.AllowLocalHTTP: it builds only with
// the runtest tag (internal/runslots' TestSeamsOnlyWithTag).
package main

import "github.com/vettid/vettid-agent/internal/gittransfer"

func main() { gittransfer.AllowLocalHTTP(&gittransfer.Transfer{}) }
