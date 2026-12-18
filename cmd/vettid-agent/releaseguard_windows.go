//go:build windows && releaseguard

package main

// Built only by scripts/check-release-guard (the release workflow's draft
// job and scripts/sign-release), never into a release: a map literal with
// two equal constant keys does not compile, so this file builds only
// while runsStartAfterApproval, as the Windows build compiles it, is
// true.
var _ = map[bool]int{false: 0, runsStartAfterApproval: 1}
