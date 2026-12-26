package main

import "github.com/vettid/vettid-agent/internal/channel"

// gitTransfersOn says the service offers leash.git_transfer and the stub
// hands bundles over; it is channel.FileOpOn, the one switch (AGENT-PLAN
// A3.10e). While it is false the stub passes bytes as before transfers.
const gitTransfersOn = channel.FileOpOn
