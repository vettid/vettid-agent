# Pinned sources

The connector builds on vettid-vault's reference client and wire packages
instead of reimplementing the protocol (AGENT-PLAN §2 AG2, §3.2). They
are pinned to one commit; a change to the pin is its own PR, with the
vectors of `testdata/vectors/` re-copied from the new commit and their
tests passing (AGENT-PLAN §5, §10 risk 2).

| Module | Version in `go.mod` | Commit | Date (UTC) |
|---|---|---|---|
| `github.com/vettid/vettid-vault` | `v0.0.0-20261213235001-f26927b0752c` | `f26927b0752c4872571db071893f5aba46779af9` (`main`, "Vault: held answers: the bound judged when a wait wakes; a lock ends an idle wait (§10.4.1)", #379; since #109, for `client.PollBackoff`) | 2026-12-13 23:50:01 |
| `github.com/vettid/vettid-relay` (imported directly since A2.1) | `v0.0.0-20261216153355-70b7b8697cdb` | `70b7b8697cdb2cc8465ec3116f17b45d3cf9f31e` (`main`, "relayclient: an error's Status is the HTTP response's, never the error body's", #43) | 2026-12-16 15:33:55 |

Other direct dependencies are ordinary tagged releases chosen in the PR
that adds them: `golang.org/x/crypto`, `x/sys`, `x/term`, `x/text`, and
for the Linux TPM protector `github.com/google/go-tpm` v0.9.8 (Apache-2.0,
compatible with AGPL-3.0; pure Go). `github.com/google/go-tpm-tools`
v0.4.11 (Apache-2.0) is used only by tests, for its TPM 2.0 simulator
(the Microsoft reference implementation, built with cgo on the Linux CI
job); it is not linked into the binary.

`github.com/modelcontextprotocol/go-sdk` v1.8.0 (the official MCP Go
SDK, 2026-09-04; MIT, with new contributions under Apache-2.0, both
compatible with AGPL-3.0) is used only by tests: its client drives the
connector's MCP server over standard input and output, as an MCP client
would (A3.3). It is not linked into the binary (`deps_test.go`
checks), and neither are the modules it brings into `go.mod`
(`google/jsonschema-go`, `segmentio/encoding` and `asm`,
`yosida95/uritemplate`, `golang.org/x/oauth2`, `x/sync`, `x/time`).

The server itself, `internal/mcp`, is written here on the standard
library: MCP's stdio transport is newline-delimited JSON-RPC 2.0, and
the connector needs only `initialize`, `ping`, `tools/list`,
`tools/call` and `notifications/cancelled`. The SDK's server package
would compile in its HTTP transports (streamable HTTP and SSE, with
their OAuth support) and several third-party modules, none of which a
stdio-only connector may use (AGENT-PLAN AG1a), and it builds tool
results through `encoding/json`, which the connector avoids for item
values so that it can zero its copy (README, "Configuring an MCP
client"). Supported MCP versions: 2025-11-25, 2025-06-18, 2025-03-26
and 2024-11-05.

## Why these commits

- **vettid-vault `271f3e2`** (A2.2) adds to the A0.2 pin `1ef2dd9` the
  client's `Config.Persist` (AGENT-PLAN §7.1 AV1: the device state is
  saved after a collected batch is handled and before it is
  acknowledged, with the deposits that handling makes kept in a saved
  outbox, and `device.paired` recorded while it is handled), the wallet
  calls moved to `client/wallet` (AV4), and the vault's bound on
  access-session prompts (AV6). The vault's vectors used here are
  unchanged between the two commits (same sha256). The module has no
  tags, so the dependency is a pseudo-version of a `main` commit.
- **vettid-vault `f75ea0b`** (A2 follow-ups) adds `(*Device).Paired()`:
  `device.paired`'s fields kept in the client state, among them the end
  of the first access session (`SessionExpiresAt`), which pairing now
  records. The vectors used here are unchanged (same sha256).
- **vettid-vault `ed4b423`** adds the client's `Config.PersistBatch`
  (AGENT-PLAN §7.1 AV1): since `f75ea0b` the client holds a batch's
  responses and events from the caller until the save succeeds, so the
  save is now given them, and the connector saves the record with what
  they change (LEASH grants, the access session, `device.unlinked`'s
  wipe) before the batch is acknowledged. The vectors used here are
  unchanged (same sha256).
- **vettid-vault `a533ed5`** is the staging release 35 (tag
  `release/staging/35`), the first pin on a released vault; AV9 (item
  ways) is in every staging release from 33 on, which A3.7 needs. The
  client and the handshake now wipe the plaintext copies, bodies and
  older secrets they drop; a response or event handed on is the
  caller's to wipe (`envelope.Inner.Wipe`), and `Device.Close` is new.
  The connector calls neither yet. The vectors used here are unchanged
  (same sha256); `pair-code.json` is new upstream and not used here.
- **vettid-vault `361fd62`** (A2.5) adds `(*Device).PairBundle` (AGENT-PLAN
  §7.1 AV13): a pairing from a code's opened bundle, with the link path's
  bundle checks and the same handshake. It is vettid-vault#348 merged on
  `main`; `client/`, `vms/paircode` and `vms/invite` are the same as at the
  head that was reviewed, `7df64e2`. The vectors used here, `pair-code.json`
  among them (used since A2.5 part 1), are unchanged (same sha256).
- **vettid-relay `70b7b86`** is chosen here, ahead of the version
  vettid-vault `f26927b` requires (`36c2b41`, which Go's minimal version
  selection kept until then): with it a relay error's `Status` is the
  HTTP response's, never one an error body claims, so the connector's
  reading of a refusal (a `retry_after` on a 429 or 5xx) cannot be
  turned by the body. Before, `bb59503` and `cc3ce89` were the versions
  vettid-vault required. It is recorded so that a relay change reaching
  the connector is visible in review.

## What is used

- `github.com/vettid/vettid-vault/client`: pairing, the vault session,
  tokens and LEASH (AGENT-PLAN §3.2).
- `github.com/vettid/vettid-vault/vms/leashwire`: the reference verifier
  of delegations and status statements (VAULT-MESSAGING §10.11).
- `github.com/vettid/vettid-vault/vms/invite`, `vms/handshake`,
  `vms/envelope` and `vms/suite`: the pairing code's checks and the
  `invite.json` and `handshake.json` vectors (A2.1); the tests' simulated
  vault builds its messages with them.
- `github.com/vettid/vettid-relay/relayclient` and `relayauth` (a direct
  dependency since A2.1, at the version vettid-vault requires): a relay
  error's status, and the tests' simulated relay.

Both are outside the vault module's `internal/`; their own imports of
`internal/strictjson`, `internal/cbor` and `internal/der` are allowed
because those packages are inside the vault module. Since AV4 the wallet
calls are in `client/wallet`, which the connector does not import, so
btcsuite/btcd and decred secp256k1 are no longer compiled in.

## Checks

- `go mod verify` (CI, every platform).
- `deps_test.go`: imports `client` and `vms/leashwire` and uses one
  exported function of each.
- `deps_test.go`: the binary imports no package of the MCP Go SDK.
- `vectors_test.go`: the vault's `leash.json` vectors against
  `leashwire.VerifyPresented`; see `testdata/vectors/SOURCE.md`.
