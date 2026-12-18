# Dev-stack tests (AGENT-PLAN §4.8, §6 A2.4 and A3.4): the connector
# against vettid-vault's local dev stack. They are built only with the
# `devstack` tag and do not run in CI. They use the stack that runs for
# VETTID_DEVSTACK_DATA (default: the user cache directory's
# vettid-devstack), or start one from the vettid-vault checkout in
# VETTID_DEVSTACK_SRC (8 GB of memory available, one stack at a time) and
# stop it at the end. -p 1: one package, one stack, one test at a time
# (AGENT-PLAN §9 rule 8).

GO ?= go

.PHONY: test release-sign-test devstack-test devstack-hold-test launcher

test:
	$(GO) vet ./...
	$(GO) test -p 1 ./...

# The release signature scripts (sign-release, verify-release,
# verify-tag, verify-reproducible's reading of a signed SHA256SUMS) and
# check-release-guard, with throwaway keys made for the run and a stub gh;
# no network (the guard builds small made-up trees with Go).
release-sign-test:
	scripts/test-release-signing
	scripts/test-sign-release
	scripts/test-release-guard

# The exit tests of A2 and A3 (about 5 minutes on a running stack),
# without the hold step.
devstack-test:
	$(GO) test -p 1 -count=1 -tags devstack -timeout 60m -v ./internal/devstack/

# The hold step of A3's exit test (owner_check_required): the dev stack
# has no clock for the owner check, so it waits for a real one-hour
# deadline and takes over an hour.
devstack-hold-test:
	VETTID_DEVSTACK_HOLD=1 $(GO) test -p 1 -count=1 -tags devstack -timeout 120m -v -run '^TestExitA3Hold$$' ./internal/devstack/

# The separate-account mode's run starter on Windows (AGENT-SEPARATE-ACCOUNT
# §3 (f)): always a GUI-subsystem program (-H=windowsgui), so it has no
# console and no conhost. TestLauncherBuildIsGUI pins this line.
launcher:
	GOOS=windows GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -tags= -ldflags "-H=windowsgui" -o vettid-agent-launcher.exe ./cmd/vettid-agent-launcher
