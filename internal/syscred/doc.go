// Package syscred seals the connector's data key as a systemd credential
// and checks for a TPM 2.0 (AGENT-LINUX-RUNTIME §5; AGENT-PLAN §4.2, "In
// the separate-account mode"). It is root's side: the service only reads
// the unsealed key (internal/protect, the systemd-cred protector).
//
// The key goes to `systemd-creds encrypt` on standard input, never in an
// argument or the environment; the tool is run by absolute path with a
// fixed environment; the sealed file is written as data-key.cred.new,
// synced, and renamed over data-key.cred, so the credential is never
// missing; the old sealed bytes are overwritten after the rename, as a
// best effort.
package syscred
