// Package syscred holds what is decided about the connector's data key
// sealed as a systemd credential, without touching a key (AGENT-LINUX-RUNTIME
// §5; AGENT-PLAN §4.2, "In the separate-account mode"): what
// `systemd-creds has-tpm2` says, and what install and pair do with it.
//
// Sealing itself, which handles the key, is in internal/protect
// (CredSealer), the one package besides internal/state that holds key
// bytes. Nothing here reads, makes or writes a key or a file.
package syscred
