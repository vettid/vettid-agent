# VettID agent connector

`vettid-agent` is a small program that runs next to an AI agent and gives
it a narrow, audited way to use what a VettID member has delegated to it.
It pairs with the member's vault as a device of role `agent`
(VAULT-MESSAGING §6.7), acts only within access sessions and approvals
the member grants on their phone (§6.8), and reaches the member's items
under LEASH grants (§10.11). The vault, not the connector, enforces the
grants, limits and approvals.

The agent talks to it as an **MCP server over standard input and
output**: the MCP client (an IDE assistant or an agent framework) starts
`vettid-agent mcp` itself, and the process exits when the client closes
it. There is no daemon, no local socket and no network listener; the
only network traffic goes to the vault's relay.

## Status: being rebuilt

The 2026-05 connector, written for the retired vettid.dev service, has
been removed. Its last state is kept at the tag `legacy-v1-final` and on
the branch `legacy/v1`; its old releases do not work with the current
vault.

The rebuild follows the agent connector plan,
[AGENT-PLAN](https://github.com/vettid/vettid.org/blob/master/docs/AGENT-PLAN.md),
in small phases. Today the binary has `pair`, `version`, `status` and
`mcp` (the MCP server with the five LEASH tools); `forget` is listed as
not yet available. Running programs and opening proxies with a secret
are not available yet: they will need the connector installed as a
service in an account of its own (below, "The connector in its own
account").

**It needs a staging vault.** Only vaults whose release channel lists the
optional `leash` feature answer agent pairing. Staging images list it;
production does not yet, so no production vault can pair a connector
until a production release lists `leash`. Until the phone app can pair
agents, development runs against vettid-vault's local dev stack.

## Build and test

Go at the version in `go.mod` or later.

```sh
go build -o vettid-agent ./cmd/vettid-agent
./vettid-agent version

go vet ./...
go test ./...
go test -race ./...    # where cgo is available (Linux, macOS)
```

CI runs `go vet`, `go test` (with `-race` on Linux and macOS), gitleaks
and govulncheck on Linux, macOS and Windows runners. Release binaries are
built differently, reproducibly: see [Releases](#releases).

### Dev-stack tests

`make devstack-test` runs the connector against vettid-vault's local dev
stack (its README, "Local dev stack" and "A member for an agent"): the
binary built with the `devstack` tag pairs, runs as an MCP server for
the MCP Go SDK's client, and is checked against a test vault whose app
is the stack's `vaultctl` (`internal/devstack`). They do not run in CI.

| Variable | |
|---|---|
| `VETTID_DEVSTACK_DATA` | the stack's data directory (default: the user cache directory's `vettid-devstack`, as the stack's `-data`); a stack that runs for it is used and left running |
| `VETTID_DEVSTACK_SRC` | a vettid-vault checkout: when no stack answers, the tests build `cmd/devstack` from it, start it (only with 8 GB of memory available) and stop it at the end |
| `VETTID_AGENT_BIN` | a connector already built with `-tags devstack` (default: built by the tests) |

One stack at a time and `go test -p 1`. A2's exit test waits out the
real 10-minute quiet period after it ends the session from the app
("Access sessions and `status`"), so it takes over 10 minutes. The hold step of A3's exit test
(`owner_check_required`) waits for a real one-hour owner-check deadline,
because the dev stack has no clock to move for it; it runs only with
`make devstack-hold-test` (over an hour).

A `devstack` build reaches a dev stack when `VETTID_AGENT_DEVSTACK` names
the stack's control port (`ctl` in its `ready.json`): relay requests for
the stack's relay origin (`https://relay.vettid.test`) are dialed at its
TLS front on the loopback interface, trusting only the TEST TLS root its
`GET /dev/trust` serves, and any other host is refused. The tag is never
in a release build.

## Design rules

- Item values pass through to the agent and are never written to disk or
  logs; nothing caches a secret beyond the one tool result.
- One connector, one vault: each MCP client gets its own state directory
  and its own pairing, which the member can remove separately.
- Keys at rest are wrapped by a platform protector (TPM 2.0, macOS
  Keychain, Windows DPAPI) or, where none exists, a passphrase. The
  state file's format, owner-only rules and lock are in
  [docs/STATE-FILE.md](docs/STATE-FILE.md).

## Pairing

On your phone, open Devices & agents and choose Pair an agent; then, on
the computer where the agent runs:

```sh
vettid-agent pair --state-dir ~/.config/vettid-agent/my-client
```

and type the 8-character code your phone shows (`XXXX-XXXX`) when asked,
or paste the link your phone shows under "Show a link instead" (or give
either as the last argument, or on standard input; a code on the
command line can be seen by other users of the computer while the
command runs). If your phone shows a relay under the code, add
`--relay` with it, as your phone shows it. A link, in its forms
`https://…/connect#…` and `vettid://connect#…`, is also accepted inside
surrounding text. Checking a code needs about 350 MB of free memory for
a moment. Each MCP client gets its own state directory, and so its own
pairing, which your phone lists and removes separately.

The connector shows a six-digit code: approve on your phone only if the
phone shows the same one. It then waits up to 10 minutes for your
decision. `--label` sets the name your phone shows (default "Agent on
<host name>"). Everything is written to standard error; the pairing code
is never written anywhere, and the six-digit code only to your terminal.

The keys are protected as described below: the TPM on Linux, the
Keychain on macOS (signed app only), DPAPI on Windows, a passphrase
where there is none of these. A TPM, Keychain or DPAPI that is present
but does not work makes `pair` stop with the cause and the fix;
`--passphrase` chooses the passphrase protector instead (not bound to
this computer).

If the wait is interrupted after the six-digit code was shown, the keys
are kept: run `vettid-agent pair --state-dir …` again, without a code,
before the 10 minutes end, and it keeps waiting with the same keys
(approve only if your phone shows the code shown earlier). Run it with
a new code instead, or interrupt it before the six-digit code is shown,
and the unfinished pairing is discarded; a new pairing always uses new
keys. A rejection on the phone, or the end of the 10 minutes, deletes
the unfinished pairing. A state directory that holds a completed
pairing is not paired again unless you add `--restart` (then remove the
old pairing on your phone).

The connector gives up at the end of its 10 minutes, measured from just
before it creates its keys, so it stops no later than your vault. If
you approve on the phone in the seconds after the connector gave up,
the phone lists an agent whose keys no longer exist: unlink it in
Devices & agents. The same applies if the connector reports that it
could not save its keys after your approval.

Codes are accepted only for relays reached over HTTPS, and the relay
named in the code must be the vault's relay recorded in the invitation
the code commits to; a code whose relay was changed is refused before
its six-digit code is shown. Builds with the `devstack` tag (for
vettid-vault's local dev stack, never a release) also accept a
plain-HTTP relay on a loopback address.

## Running for an MCP client

The MCP client starts the connector itself, for example with the command
`vettid-agent mcp --state-dir ~/.config/vettid-agent/my-client` (and
`--passphrase-file PATH` or `--passphrase-fd N` where the keys are
protected by a passphrase: `mcp` never asks on the terminal, because its
standard input carries MCP messages). It holds the state directory's
lock while it runs (a second one on the same directory exits with "in
use by another agent app"), stays connected to your vault, and exits
when the client closes its standard input. Standard output carries only
MCP messages; notices go to standard error (`--verbose` adds each
message's type and id, never its contents).

While it runs it collects what the vault sent and saves its state before
telling the relay a message was received, so that a crash never loses a
key change or a token: what was not saved is collected again (a save
that keeps failing, such as on a full disk, is retried with a pause of
up to 30 seconds, and logged once when it starts failing and once when
it works again). It asks the vault for its status when it starts and
every 6 hours, rather than relying on having seen every notice.

If you remove the agent on your phone, the vault tells the connector,
which deletes its keys from this computer and exits saying so (if the
deletion fails, run it again to retry, or delete the state directory:
the protectors of this version keep no key outside it). If the relay
refuses the agent, it collects what is still waiting for up to a minute
in case that notice is among it, then exits saying so and keeps its
keys; `vettid-agent forget` (to come) deletes them.

### The connector in its own account

Programs run with a secret, and proxies, will work only when the
connector runs as a service in an account of its own, so that the agent
cannot read the connector's keys, a run's secret or a proxy's value. On
Windows, `vettid-agent install` installs the service (below, "Installing
on Windows"); running programs and opening proxies through it are still
being built. Its parts in this version:

- `vettid-agent mcp --name NAME` is what the MCP client starts in that
  mode. It holds no keys, no state and no values: it passes the MCP
  client's messages, unchanged, to the service of the pairing NAME and
  its answers back, and exits when the client closes its standard
  input. It takes only `--name` and `--verbose` (`--run-path` and
  `--run-env` are the service's, set by an administrator). On Windows it
  reaches the service through a named pipe only the member, the service
  and an elevated administrator can open, and it checks that the pipe
  belongs to the service before it sends anything. Without the service
  it still answers the MCP client, with every tool saying that the
  connector service is not running (`service_not_running`), or that the
  service is another version (`versions_differ`). To an account that
  may not use the pairing it answers `not_allowed`: "This account can't
  open this pairing's connector service: only the member it belongs to
  can, and an administrator running as administrator."
- `vettid-agent pair --name NAME`, `status --name NAME` and
  `forget --name NAME` send their request to that service and show its
  answer. `pair` and `forget` need an administrator; `status` does not.
  On Windows the service refuses `pair` and `forget` even to an elevated
  administrator when User Account Control is off, or when the pairing's
  member is the built-in Administrator: an elevated program can't then be
  told from the member's own. It also refuses `pair` to the member when
  the member's account is in Administrators (added after install), as it
  refuses it the tools; that member may still `forget`, elevated.
  An administrator who is not the member can use `pair`, `forget` and
  `status`, never the tools.

On Linux and macOS this mode is not built yet: `--name` finds no
service.

### Installing on Windows

Each pairing is installed by an administrator, with its own name, for
one member: the Windows account the agent runs in. Below, `<n>` is the
pairing's name (1 to 32 lowercase letters, digits or hyphens) and
`<account>` the member.

**Before you start.**

- The member must be a standard account: not an administrator, not
  in Administrators (directly or through a group), and holding none of
  the privileges that let a program act as another account (for example
  through Backup Operators). Make a standard account for daily use and the
  agent if you don't have one.
- The member must not be in Hyper-V Administrators or in this computer's
  docker-users group, directly or through a group (Everyone, INTERACTIVE
  and the like included): their members can take over the computer
  without being administrators. A docker-users group of a domain doesn't
  count. After a change to the member's groups, sign it out and in again.
- A domain account is checked by a token the domain builds for it
  without its password (an S4U network logon), with the groups and
  rights that token holds, and by explicit checks of what a sign-in
  adds: the groups a token gets by how the account signs in
  (INTERACTIVE, CONSOLE LOGON and the like) must not be in Administrators
  or in a local group holding one of the refused privileges. For that,
  install runs a check as SYSTEM, in a service of its own
  (`vettid-agent-member-check-` and a random suffix) that is removed as
  soon as it ends, and that stops by itself, without a pass, after 100
  seconds; the domain must be reachable; an upgrade and a
  repair check again, and need the domain too; before an upgrade
  changes anything, it first looks for a domain controller of the
  member's domain, by its DNS name, for up to 30 seconds. If the token can't be
  built (no domain controller reached, an account disabled, locked out
  or not allowed to access this computer from the network), the install
  is refused and says why. Groups that depend on how the account signed
  in (smart card policies, authentication mechanism assurance) are not
  in such a token, and are not checked. Each check leaves one error
  event 7024 in the System log ("terminated with the service-specific
  error"), a pass included: that is how the check hands its verdict to
  the installer, and it is expected. Work accounts (Entra ID) are
  refused in this version: whether such an account is an administrator
  can't be checked yet.
- User Account Control must be on. Install from an administrator account
  through its consent prompt: SYSTEM is refused as an installer, and so
  is the built-in Administrator unless Admin Approval Mode is on for it.
  With User Account Control set to "never
  notify", the elevation below protects nothing, since the agent can
  elevate the same way.
- The build is not signed yet, so Windows shows "Unknown publisher" and
  SmartScreen may warn before it runs.
- Copy `vettid-agent.exe` and `vettid-agent-launcher.exe` into a folder
  only administrators can change (for example a new folder under
  `C:\Program Files`), and run them from there. Install refuses any other
  folder, such as Downloads: another account could swap the file there
  before it is read.

**Install.** From a prompt opened with "Run as administrator":

    "<folder>\vettid-agent.exe" install --name <n> --member <account>

It prints the account and its SID and asks you to confirm (`--yes`
skips the question; the account is printed either way).

For runs, add `--run-path <folder>` (at most 16) for each folder where
a program named without its path is also looked for, after Windows'
own folders. Each must be one only an administrator can change, as must
every folder above it. Add `--run-env <NAME>=<VALUE>` (at most 32) for
each variable every run is given. A run variable is for a setting a
program needs, not for a secret: secrets come from the vault. Install
checks both before it changes anything and writes the folders with any
links resolved. The service checks them again each time it starts. If
the file, a folder or a variable no longer passes, it refuses to start,
and `status` says which and what an administrator can do: restore the
folder's or the file's permissions, or uninstall and install the pairing
again. In this version the run path and variables of an installed
pairing can't be changed otherwise. Install names the variables but
never shows their values; `status` shows the run path and the names to
an elevated administrator only, and the service's log says only which
part was refused.

It makes:

- the program folder `C:\Program Files\VettID\<n>\`, which only an
  administrator can change;
- the configuration `C:\ProgramData\VettID\agent\<n>.json`, which the
  member and the service can read and only an administrator can change;
- the run configuration `C:\ProgramData\VettID\agent\<n>.run.json`,
  holding the run path and variables, which only the service can read
  and only an administrator can change; an upgrade or a repair leaves it
  as it is;
- the service `vettid-agent-<n>`, which runs as
  `NT SERVICE\vettid-agent-<n>`, starts on demand, and has one granted
  privilege (`SeAssignPrimaryTokenPrivilege`); the member may start it
  and query its status, nothing more. Its access list leaves out
  Windows' usual entry for interactive users, so `sc qc` and `sc sdshow`
  on it need an administrator; `sc query` works for the member;
- its event source in the Application log;
- two run accounts, `vtdr-<8 hex>-1` and `-2`, hidden from the sign-in
  screen, each allowed to sign in as a batch job only, with a random
  password only the service holds, and denied the scheduled-task
  folders;
- the Start menu shortcuts "Pair <n>" and "Forget <n>", in the Start
  menu's VettID folder. Only an administrator can change what is in it;
  some accounts can move the folder away, and an upgrade or a repair
  puts it back.

The service starts once to take the run accounts' passwords. If that
hand-over fails, the install is kept, runs stay held, and it says what
to do.

**Pair.** Use the Start menu's "Pair <n>", or, from a prompt opened with
"Run as administrator",

    "C:\Program Files\VettID\<n>\vettid-agent.exe" pair --name <n>

and type the pairing code when asked. Start `pair` and `forget` only
these two ways: a program in the member's account can put its own
`vettid-agent` first on the member's `PATH`, or its own "Pair <n>"
shortcut in the member's Start menu. When Windows asks for consent,
select "Show more details" and check that the program is
`C:\Program Files\VettID\<n>\vettid-agent.exe`. That path is the
check: pair also prints its own path first, but another program in its
place could print anything. The shortcut's window stays open until you
press Enter.

**Status.** `vettid-agent status --name <n>` needs no administrator.
Run elevated, it also checks the run accounts' sign-in rights and
scheduled-task entries. It says when an upgrade or repair holds runs:
one that stopped part way (its window closed, say) may also have left
the service's start disabled; run the upgrade or the repair again.

**Share a folder.** A run starts in a folder of its own. To let it start
in a folder of yours (a run's `cwd`), an administrator shares that
folder with the pairing's run accounts, from a prompt opened with "Run
as administrator", by the program's full path, as for `pair`:

    "C:\Program Files\VettID\<n>\vettid-agent.exe" share --name <n> C:\Projects\app

The share is read-only unless `--write` is added; runs then may change
what is in the folder. The member must also list the folder for the
item on the phone: neither alone lets a run start there. A run can
read every folder shared with the pairing, not only the ones its item
lists. A read-only share also denies the run accounts write that comes
from elsewhere (for example "Authenticated Users: Modify" inherited from
`C:\`, or a file's own entry giving it), and it gives you what a run
account owns inside the folder. A folder a run account owns itself
can't be shared: make yourself its owner first.
`share` says when another entry in the folder's permissions gives the
run accounts write. `--remove` takes the share away:

    "C:\Program Files\VettID\<n>\vettid-agent.exe" share --name <n> --remove C:\Projects\app

A link, a junction, a network folder, a drive's root and the connector's
own folders can't be shared, nor can a folder inside a shared folder or
holding one. Nor can Windows' own folders: the Windows folder and the
Program Files folders, with anything inside or above them, and
ProgramData and the Users folder themselves or anything above them (a
user's own folders under Users can be shared). Links inside the folder are not followed; another special
folder inside (a cloud folder, say) stops `share`, which then says to
move it out. A
file inside with a second name (a hard link) may have that name outside
the folder: in every mode `share` names the ones you own, since it
changes them under that name too (with `--write` runs can change them
there, read-only they can read them there, and `--remove` takes the
run accounts' entries off there too); one a run account owns stops `share`, which
then says to delete it, and one anyone else owns stops it and says to
move it out. Name the folder by its real path. `share` is refused while
a run of the pairing that has started is live (wait for it to end, or
restart the service), and no run starts while it works; a request still
waiting for approval doesn't stop it, but if it is approved meanwhile
it must be made again. One `share` runs at a time on the computer, for
every pairing. A folder can be shared with the pairings of one member
only. Don't move things inside the folder while `share` works: an item
moved meanwhile may keep the permissions it had; run the command again.
`status`
lists the shares, and one that stopped part way as unfinished; a run
can't start in that folder until `share` is run again. Uninstall
takes every share's entries away before it deletes the run accounts,
within ten minutes for all of them; a busy folder is tried again a few
times. A folder it can't finish (moved, deleted or busy, say) is named at
the end, with why and what is left in it. While a run account is left
too, the folders still to finish are kept in `shares.left` in the
program folder (Administrators and SYSTEM only), and running uninstall
again finishes them; when that list can't be written or read, the state
folder is kept instead, as the record of the shares. A `shares.left`
that is not of its form, or that others could change, is moved aside to
`shares.left.unread` (or, when that is taken, `shares.left.unread.2` to
`.9`) and never read: uninstall names it each time, and
an administrator looks at it and deletes it, since the program folder,
and so a new install of the pairing's name, waits for that. Uninstall
waits for no `share`: if one is running, it stops and changes nothing.

**Run in a shared folder.** A run's `cwd` must be in a folder the item
lists on the phone and in a finished share of this pairing; otherwise
the run is refused before it starts. The folder the phone approved, as
the vault's answer names it, decides; until a vault sends it, nothing
runs in a member folder. Folders are matched with their capitals as this
computer shows them (only the drive letter's case is ignored): list a
folder on the phone exactly so, and share it again if it is renamed in
case only. For a folder
the item lists as read only, the run is also refused while its share
grants write, or while the run account may write or delete in the
folder itself for any other reason: share it read only, or allow
changes to it for the item on the phone. Write deeper inside the folder
is not checked there; a read-only share denies it. A program run for an
item can reach every folder that is shared with this computer's
pairing, not only the folders listed for that item. The item's list
decides where a run may start and where files are copied. Share only
folders you are willing for every item of this pairing to reach.

**Upgrade.** Put the new version's two files in a folder only
administrators can change, and from a prompt opened with "Run as
administrator" run that new program:

    "<folder>\vettid-agent.exe" install --upgrade --name <n>

It stops the service, replaces the program, starts the new one, and
hands the service new passwords for the run accounts; the pairing
stays, and the service starts on demand as before. Runs are held while
it works, and stay held if it stops part way, until an upgrade or a
repair finishes.

**Repair.** If `status` says runs are held (for example because a
scheduled-task folder's permissions changed), run, elevated,

    "C:\Program Files\VettID\<n>\vettid-agent.exe" install --repair --name <n>

It gives the run accounts new passwords and restores their
scheduled-task entries; the program files stay. Whether a Windows
feature update or an organization's policy resets those permissions is
not measured: if one does, runs stop until an administrator runs the
repair.

**Uninstall.** From a prompt opened with "Run as administrator":

    "C:\Program Files\VettID\<n>\vettid-agent.exe" uninstall --name <n>

The service deletes the pairing's keys first. If it can't, uninstall
stops and removes nothing; `--keys-overwrite` then overwrites the keys
as an administrator instead and goes on. Then it removes the run
accounts and their rights and entries, the service, its grant and event
source, the state, the run configuration and the configuration, the
program folder and the shortcuts. Your vault still lists the agent until you remove it in the
VettID app. Uninstall stopped part way can be run again; it resumes.

What may be left, and is named when it is:

- the service account's profile, which Windows can keep in use well
  after the service is gone (more than 10 minutes on a test runner):
  run uninstall again after a restart;
- a program file in use (for example by the member's MCP client), which
  Windows removes at the next restart.

**Accounts left as they are.** Uninstall removes only the run accounts
that the install's record of their SIDs (`runners.sid` in the program
folder) vouches for. An account with a run account's name that the
record doesn't vouch for (no record, a record that can't be trusted, or
another SID), and a run account renamed since, are not touched: not
deleted, not disabled, and nothing taken off their SIDs. Uninstall
removes everything else, names each such account last with what to do,
and exits with status 3. It also exits with 3 when the record can't be
trusted, or when shared folders may keep entries it can't attribute;
it names those folders. Exit status 1 means something else was left
(listed on standard error); 0 means all was removed. While an account
has a run account's name, installing the pairing again is refused.

Not named: a `VettID` folder in the Start menu that was moved or renamed
keeps its shortcuts, since uninstall looks for that folder only by its
name.

**A stuck install lock.** Installs, upgrades, repairs and uninstalls
take `C:\ProgramData\VettID\install.lock`, and wait up to 5 minutes for
another to finish. A lock left by a power loss blocks them until an
administrator deletes that file.

## Configuring an MCP client

Give each MCP client its own state directory, and pair it first
(`vettid-agent pair --state-dir DIR`, above). Then add the connector to
the client as a **stdio** server whose command is `vettid-agent` with
the arguments `mcp --state-dir DIR`. Most clients take a JSON entry of
this shape (the file and the name of the top-level member differ from
client to client; see its documentation):

```json
{
  "mcpServers": {
    "vettid": {
      "command": "/usr/local/bin/vettid-agent",
      "args": ["mcp", "--state-dir", "/home/you/.config/vettid-agent/my-client"]
    }
  }
}
```

Clients that add servers from the command line take the same command,
for example `<client> mcp add vettid -- vettid-agent mcp --state-dir
DIR`. Use absolute paths: the client may start the connector in another
directory and with a smaller `PATH`. Where the keys are protected by a
passphrase, add `"--passphrase-file", "/path/to/file"` (a file only you
can read); `mcp` never prompts. Other flags: `--access-minutes N` (the
access session it asks your phone for, default 60) and `--verbose`
(logs each message's type and id, and each tool call's name and
outcome, to standard error, which most clients keep in their MCP log).

The connector speaks MCP versions 2025-11-25, 2025-06-18, 2025-03-26 and
2024-11-05 (a client that asks for a newer one is offered 2025-11-25),
over standard input and output only. It offers these tools:

| Tool | What it does |
|---|---|
| `leash.list_available` | The items you shared with this agent: id, name, category and field labels, never values, and how you allow the agent to use each (`ways`: `use`, and where you allowed them `run`, `proxy` or `reveal`; the `programs` it may be run with and the `hosts` of its proxy, when your vault sends them) |
| `leash.execute_action` | HMAC-SHA-256 of the agent's data keyed with one field's value, computed in your vault: the value never reaches the agent (the best way where it suffices) |
| `leash.run_with_secret` | Runs one program with one field's value, given to that program only, and returns its exit code and its output with the value redacted. Only with the connector installed in its own account (`vettid-agent install`): here it answers `separate_account_required`, and nothing is sent to your vault |
| `leash.request_secret` | An item's values (all fields, or those named), as the last resort: only for an item you allowed to be shown to this agent (`reveal`), asked on your phone every time |
| `leash.check_status` | The outcome of a request that answered `pending` |
| `leash.connection_info` | The vault and device ids, last contact, access session, grants, whether the agent is paused, whether your vault waits for your daily check |

Every result is a JSON object, as structured content and as the same
JSON in text (`leash.request_secret`'s results, and a `leash.check_status`
result that holds an item's values, as text only), with `status` `ok`,
`pending` (with a `request_id`) or
`error` (with a stable `code` and a `message`, and `request_id` or
`retry_after` where they apply; the result is then marked as an error).
The codes are your vault's (`forbidden`, `denied`, `approval_timeout`,
`not_found`, `limit`, `way_not_allowed` with the `ways` the item allows,
…) or the connector's own: `access_requested`,
`access_denied`, `vault_unreachable`, `clock_wrong` ("Couldn't reach
your vault: this computer's clock may be wrong. Check its date and
time, then try again."), `owner_check_required`, `suspended`,
`expired`, `bad_request`, `rate_limited_local`,
`vault_too_old` (your vault does not number its grant sets; update it),
`superseded` (not expected: another copy of the request took its
place) and `withheld` (the answer with the values was lost twice; see
below).

When an answer is lost, the connector sends the request again under the
same id, and your vault answers that from its record of answers: for
`leash.request_secret` a copy without the values (it never stores them
there). The connector then asks once more, as a new request, which your
vault counts and may put to you on your phone again. An answer without
values is never handed to the agent as an empty item.

The connector answers up to 120 tool calls in a burst and then 2 a
second; calls beyond that get `rate_limited_local` before anything
reaches your vault.
A tool call returns within about 20 seconds; while your vault waits for
your daily check, a tool call makes the connector ask it again at most
once a minute, so that the agent can continue soon after you check in.

An item's values reach the agent's MCP client in one tool result
message, **as text only**: one text block holding the JSON, without
structured content, so that each value appears in it once (MCP
recommends both forms for structured results; following that would
send each value twice, and every client reads the text). The connector
writes that message once, from one buffer that it zeroes
after the write, and never logs or stores a value. Before it is
collected, a result is kept **in memory for up to 10 minutes** (a
request still waiting for your approval, then for `leash.check_status`)
and zeroed when it is returned or dropped. Buffers outside the MCP
layer are **not** zeroed: the vault client's and the envelope
package's decryption buffers, copies Go's runtime makes, and the pipe
to the client. What the client does with a value (its context, its
logs) is up to the client.

> **Shared values may stay on disk.** `leash.request_secret` hands an
> item's values to the agent's app. Many apps keep tool results in their
> chat history or logs on disk, so a value may stay there after the task.
> The connector wipes only its own copies. Share with an agent only the
> items you accept being stored that way. Safer ways for an agent to use
> a secret are planned.

The connector runs at most 64 tool calls at once. A client that stops
reading standard output stops the connector reading standard input,
so it does not grow without bound; until the client reads again, a
written result (and its values) stays in memory. On SIGINT or SIGTERM
the connector still exits within about 4 seconds: it ends a write the
client does not read where the pipe allows that, and otherwise exits
without finishing it, saying so on standard error.

## Access sessions and `status`

The agent acts only within an access session that you allow on your
phone (VAULT-MESSAGING §6.8). When a tool call needs one and there is
none, the connector asks your vault for access (one hour, or what
`--access-minutes` of `vettid-agent mcp` sets) and the tool
answers "This agent needs access to your vault. Allow it on your phone,
then try again." It never asks more than once at a time, waits 10
minutes after you decline or leave a request unanswered or end its
access on your phone, asks at most 6
times an hour, and waits as long as your vault says when it answers that
the last request was too recent. While your vault waits for your daily
check, it asks for no access (it only asks your vault whether the check
was done, at most once a minute and only when a tool is called).

The connector saves the session your phone grants together with the
message that brought it, including a first session granted with the
pairing. Your vault has no message that tells an agent its current
session, so at start the connector checks a saved, unexpired session
with one request that needs a session (it shows nothing on your phone).
A connector paired by an earlier version, whose first session is not
known, checks the same way before asking for access for the first time.

`vettid-agent status --state-dir DIR` shows what is saved: whether the
connector is paired (its name, device and vault ids), the access session
and the grants as last saved, how the keys are protected, and that runs
and proxies are off (the connector runs in the agent's account). It does not contact the
vault or the relay and does not take the state directory's lock, so it
can run next to `vettid-agent mcp` and then shows that process's last
saved state. It shows no keys or tokens.

## Requests for items and approvals

The MCP tools reach your items through your vault's LEASH
requests (VAULT-MESSAGING §10.11): the list of items you shared with the
agent, reading an item, and using a field without revealing it (an
HMAC-SHA-256 keyed with the field's value). Your vault decides each
request from the agent's permissions: it answers at once, refuses, or
asks you on your phone first.

- A tool call waits up to 20 seconds in all, including asking your
  vault whether it has an access session. If your vault has not
  answered by then, for example because it is waiting for your approval
  (up to 5 minutes), the tool answers with a request id, and
  `leash.check_status` gives the outcome later. The connector keeps
  waiting for the answer while it runs (also through a pause of up to
  30 seconds while it cannot save its state). A request for access that
  your vault has not answered within the 20 seconds goes on in the
  background; the tool answers "Your vault did not answer…", and the
  next call says access was requested.
- A request that gets no answer is sent again, at most twice, as the
  same message, so that your vault answers the copy instead of running
  it again. A request your vault answered (refused, declined on your
  phone, timed out, or anything else) is never sent again on its own.
- If your vault sends nothing at all within the tool's 20 seconds (it
  may be locked), the tool says "Your vault did not answer. It may be
  locked; unlock it on your phone." with the request's id, and so does
  `leash.check_status`; the request stays open, and its answer is still
  collected once your vault answers. `leash.connection_info` then shows
  the access session as `unknown`, and the next request is checked with
  your vault first. A vault that is only slow (it has sent something
  meanwhile, or is waiting for your approval) is shown as pending.
- While your vault waits for your approval, `leash.check_status` says
  so. Once the time for it has passed, it says that instead and the
  request stays pending until your vault's own answer comes (normally
  `approval_timeout`).
- If your vault starts asking for your approval only after every copy
  of a request went unanswered (for example, it was locked for longer
  than the copies wait, and is unlocked later), the connector has
  already answered `vault_unreachable` and no longer waits. Your phone
  still asks you, and your vault still runs the request if you approve,
  but the answer is dropped and never reaches the agent. Decline such a
  late request; the agent asks again if it still needs it.
- Results are kept in memory for at most 10 minutes and returned once;
  an item's values are zeroed in memory once passed to the agent or
  dropped. Nothing of a request is written to the state file, so a
  result does not survive a restart of the connector: the agent asks
  again.
- Logs carry the kind of request, its id and the vault's error code,
  never an item's name or values.

## Grants

What the agent may do is set on your phone as **grants** (VAULT-MESSAGING
§10.11): each names one permission (reading items you tagged for it, or
one kind of request), whether your phone is asked each time, its limits
an hour and a day, an optional end, and for some permissions the
connections it is limited to. Your vault decides every request; the
connector only keeps track of the grants so that it can show them and
present them.

The connector asks your vault for its grants each time an access
session starts, and keeps the updates your vault sends during the
session. It saves them, so `status` can show them, but it does not rely
on what it saved: until the grants have been read again in the current
access session it presents none. Each grant carries a delegation signed
with your credential key and a short-lived status statement signed by
your vault; the connector checks both, keeps the statement fresh (it
asks for a new one when less than a quarter of its lifetime, and at
least a minute, remains), and never presents a grant that your vault no
longer lists, that has ended, or anything at all while your vault has
paused the agent after repeated refused requests ("suspended"; you
resume it on your phone).

Messages from your vault can arrive out of order, so your vault numbers
each change to the agent's grants, and the connector keeps the highest
number it has seen: a list or update with a higher number replaces the
grants, one with a lower number (sent before a later change) is
ignored, and one with the same number only brings fresher status
statements. A grant your vault refused when asked for a statement, or a
pause your vault answered with, holds until the answer to a list the
connector sent after learning it. A vault that does not number its
grant sets is too old for this connector: nothing is presented, the
connector asks again from time to time, and tools answer
`vault_too_old`.

In the background the connector refreshes a statement only for a grant
it was asked to present in the last 15 minutes, at most once a minute;
other statements are refreshed when they are needed.

## Keys at rest on Linux: the TPM

On Linux the connector seals its state file's key to the computer's TPM
2.0 through the kernel's resource manager, `/dev/tpmrm0`, so that a copy
of the state file does not open on another computer. The user that runs
the connector needs access to that device (on most distributions,
membership of the `tss` group). Without a TPM, or without access to it,
the connector says what is wrong and how to fix it (for example, add
your user to the `tss` group), and uses a passphrase only if you ask for
one; on a computer with no TPM at all it uses a passphrase and says so.
The sealed key is not bound to PCR measurements, so firmware and kernel
updates do not lock the connector out.

The sealed key lives only inside the state file. `forget` overwrites and
deletes that file, but an old copy recovered from the disk afterwards (a
backup, a file system snapshot, a block an SSD remapped) can still be
opened on this computer until its TPM is cleared. Opening such a copy
needs the copy (from a backup, a snapshot or the raw disk) and access to
this computer's TPM.

## Keys at rest on macOS: the Keychain

On macOS the connector keeps a key for its state file's key in the
Keychain, as an item that stays on this Mac (`ThisDeviceOnly`: not
synced with iCloud Keychain, not restored from a backup onto another
Mac) and opens only for your user while the Mac is unlocked. The state
file holds the state file's key encrypted under that Keychain key, and
the item's random name; neither opens anything without the other, so a
copy of the state file does not open on another Mac or for another user.
The connector reads the item back after storing it and checks that
macOS kept it this-device-only and not synchronized, and checks that
again each time it opens the state file; otherwise it refuses.

Only the **signed vettid-agent app** can use it. macOS gives access to
this kind of Keychain item only to a program signed with an Apple
Developer ID and a provisioning profile that allows it, so the connector
is shipped (from the first signed release; "Releases") as
`vettid-agent.app`, run from
`vettid-agent.app/Contents/MacOS/vettid-agent` like any command-line
program. A binary built from source, or any copy without that
signature, cannot use the Keychain at all: `pair` then says so and uses
a passphrase (not bound to this computer), as on a Linux computer
without a TPM; the older file-based login keychain is never used,
because it ignores "this device only". A state file paired with the app
opens only with the app: another build says the Keychain is not
available to it, rather than that the key is gone.

The Keychain is locked while no one is logged in at the Mac, so the
connector cannot open its keys over SSH or from a launch daemon in that
case; it says so (run it as the logged-in user while the Mac is
unlocked). If the item is gone (deleted, or the state file comes from
another Mac or user), it says that too; pair again with `pair --restart`.

The item is named after the state directory (a hash of its path), so
wiping a state directory deletes its Keychain item even when the state
file no longer opens. When a state directory is moved or renamed (or
copied), the item follows the file the next time it is opened at its
new place, so a new pairing at the old path, and wiping it, leave the
moved one alone. After a wipe, an old copy of the state file recovered
from the disk opens nowhere. Two cases leave an item behind: a state
directory moved after pairing and wiped at its new path without its
file ever being opened there (the item opens nothing without an old
copy of the file), and a pairing interrupted between creating the item
and writing the state file (the next wipe of that state directory
deletes it). A build without the Keychain entitlement cannot see items
at all: when it discards a state file whose protector it cannot read
(`pair --restart` over a damaged file), it leaves any item the signed
app made for that directory; the signed app's next wipe of the
directory deletes it.

### Checking the Keychain protector on a Mac

The CI job (`macos-15`) cannot run the signed app, so it checks the
format, the decisions and what macOS answers a binary without the
entitlement; the following is checked by hand on a Mac with the signed
app (`scripts/build-macos-app` with the owner's identity, or a
release's zip). Use a test state directory and, for step 5, a second
Mac or a second user.

1. Pair: `vettid-agent.app/Contents/MacOS/vettid-agent pair --state-dir
   ~/vettid-kc-test`. It says "Keys are bound to this computer: macOS
   Keychain, this Mac only." (with a source build it says the Keychain
   is not available and asks for a passphrase instead).
2. `vettid-agent.app/Contents/MacOS/vettid-agent status --state-dir
   ~/vettid-kc-test` shows the pairing without the "not bound to this
   computer" notice: the key round-trips through the Keychain, and the
   item read back was this-device-only and not synchronizable (the
   connector refuses it otherwise).
3. Run `status` from a source build of the same version: it says the
   Keychain is not available to that build (not that the key is gone).
4. Over SSH with no one logged in at the Mac (or with the Mac locked
   at the login window), `status` says the Keychain is locked, with the
   fix.
5. Copy `~/vettid-kc-test` (keeping its mode `0700`/`0600`) to another
   Mac signed in to the same Apple Account with iCloud Keychain on, or
   to another user's home, and run `status` there with the signed app:
   it says the Keychain has no item for the state file's key. This is
   the "not synchronized" check end to end.
6. Copy the state directory aside, `cp -Rp ~/vettid-kc-test
   ~/vettid-kc-copy`, and check that `status --state-dir
   ~/vettid-kc-copy` opens it (the copy uses the same item).
7. Pair the test directory again, `pair --restart --state-dir
   ~/vettid-kc-test` (and remove the old pairing on the phone). Then
   `status --state-dir ~/vettid-kc-copy` says the Keychain has no item
   for the state file's key: the wipe deleted the old item, so the old
   copy of the state file opens nowhere. Delete both test directories
   (`pair --restart` on the copy is not needed: its item is gone).

## Keys at rest on Windows: DPAPI

On Windows the connector encrypts its state file's key with DPAPI in
user scope (`CryptProtectData`), so it opens only for the Windows user
who paired the connector, on this computer. Another user of the
computer cannot open it from the file alone; an administrator controls
the computer, though, and while you are logged on can obtain your DPAPI
keys from Windows' memory. Any program running as you can open it, as it
can read the state file: DPAPI protects you from other users and from a
copy of the file taken elsewhere, not from programs you run.

Exceptions that come with Windows itself:

- with a roaming profile (some company networks), the key also opens on
  the other computers of the network where your profile is loaded;
- in an Active Directory domain, the domain's DPAPI backup key, held by
  the domain controllers, can recover a domain user's keys;
- if an administrator resets your Windows password (rather than you
  changing it), Windows can no longer open keys made before, and the
  connector says so; set the old password back if you can, or pair
  again.

The connector does not refuse a domain account or a roaming profile,
but says so where it can tell: `pair` (when it chooses DPAPI) and
`status` add "This Windows account is a domain account: your
organization can recover keys protected for it." or "This Windows
account has a roaming profile: keys protected for it also open on the
other computers where your profile is loaded." It checks whether the
computer is joined to an Active Directory domain and your account is not
a local one, and whether Windows reports your profile as roaming or
names a server copy of it. If it cannot tell, it says nothing, so the
absence of these lines is not a guarantee.

When Windows cannot use the key it needs, the connector first asks you
to check that you are signed in as the user who paired it, with your
profile loaded and, for a domain account, the domain reachable (a
domain controller out of reach or a roaming profile not yet synced can
cause this for a while); pair again only if it persists.

If DPAPI does not work in the logon the connector runs in (for example
a service or scheduled task without your loaded profile or stored
password), the connector says what is wrong and how to fix it, and uses
a passphrase only if you ask for one.

The encrypted key lives only inside the state file. `forget` overwrites
and deletes that file, but an old copy recovered from the disk
afterwards (a backup, a file system snapshot, a block an SSD remapped)
can still be opened by your Windows user on this computer for as long as
your DPAPI keys exist. Opening such a copy needs the copy (from a
backup, a snapshot or the raw disk) and your Windows logon.

## Passphrase (computers without a platform protector)

Where no TPM, Keychain or DPAPI protector is available, the keys are
protected by a passphrase only: at least 12 characters, using at least 3
of lower-case letters, upper-case letters, digits, and symbols,
punctuation or letters without case (such as Chinese or Japanese
characters); spaces count for no class. It is not bound to the computer: the state file and the
passphrase open it anywhere.

The connector takes the passphrase from one of:

- a prompt on the terminal (no echo), when neither flag is given;
- `--passphrase-file PATH`: a regular file holding the passphrase on one
  line (one trailing line break is ignored). It must be private to you:
  on Linux and macOS owned by you and readable by you only (`chmod 600`);
  on Windows owned by you with no access for anyone else (for example
  `icacls <file> /inheritance:r /grant:r "%USERNAME%:F"`);
- `--passphrase-fd N`: a pipe or regular file the parent process opened
  as descriptor `N`, read up to the first line break. A regular file
  must be private to you, as for `--passphrase-file`. A pipe can be an
  anonymous pipe (preferred) or a named FIFO on disk. Every pipe must
  belong to you, and a FIFO must be mode `0600` (readable and writable by
  you only), or the connector refuses it. Descriptors 0, 1 and 2 are refused, so
  `echo … | vettid-agent … --passphrase-fd 0` is not supported; use
  another descriptor, for example a pipe from a secret store,
  `vettid-agent … --passphrase-fd 3 3< <(secret-tool lookup …)`, or a
  file made with `chmod 600`, `vettid-agent … --passphrase-fd 3
  3< passphrase.txt`, or `--passphrase-file`. On Windows `N` is an
  inherited handle value, not a C runtime descriptor.

The passphrase is read **before** the state directory is opened; a
descriptor given while the connector already holds its state directory
is refused.

## Releases

Release binaries are built reproducibly: anyone can rebuild a release
from its tag and get byte-identical files. They are static
(`CGO_ENABLED=0`) builds for **Linux amd64 and arm64** and **Windows
amd64**, plus the signed and notarized **macOS app** (Apple silicon),
which needs cgo for the Keychain and is built on the owner's Mac. The
owner signs every release's `SHA256SUMS` with the release key
("Verifying a release").

### Building

```sh
scripts/build-release              # HEAD into dist/, version "untagged"
scripts/build-release -o out v0.1.0
```

`scripts/build-release` needs git and Go 1.21 or later on Linux or macOS.
It builds the committed tree of the given commit (never uncommitted
files) in a new temporary directory, with exactly the toolchain named on
`go.mod`'s `toolchain` line: if the local Go is a different version, the
go command downloads that release (checksum-verified), and the script
refuses to build if any other toolchain answers. It sets everything that
changes Go's output (`-trimpath`, `-buildvcs=false`, no build tags,
`-ldflags "-s -w -buildid="`, `GOAMD64=v1`, `GOARM64=v8.0`, no
`GOEXPERIMENT` or `GOFIPS140`, `GOENV=off` so that `go env -w` settings
are ignored, a fresh build cache) and takes `SOURCE_DATE_EPOCH` from the
commit.

The version is the tag given as REF (`v<major>.<minor>.<patch>[-pre]`),
even if its commit has other version tags too (a release candidate and
the final release on one commit each build as themselves); any other REF
builds as `untagged`. `VETTID_RELEASE_VERSION` overrides this with
`untagged` or a version tag on the same commit. The version and the full
commit hash are embedded as one stamp, and `vettid-agent version` prints
them. The output is one binary per platform,
`vettid-agent-<version>-<os>-<arch>`, and `SHA256SUMS`.

Every binary is checked with `scripts/check-release-binaries`, which
reads Go's embedded build information and the stamp, and fails on
another toolchain, cgo, a missing `-trimpath`, a target level other than
`GOAMD64=v1` or `GOARM64=v8.0`, `-gcflags`, `-asmflags`, a
`GOEXPERIMENT`, `GOFIPS140`, a VCS stamp, any build tag, or a missing or
wrong release stamp. A build with the `devstack` tag (which accepts a
plain-HTTP relay on loopback and maps the dev stack's relay origin when
`VETTID_AGENT_DEVSTACK` is set, for vettid-vault's local dev stack) is
never a release; `vettid-agent version` says so on such a build.

### Verifying a release

Every published release carries `SHA256SUMS` and `SHA256SUMS.sig`, the
owner's signature over it. Check the signature first, then the files:

```sh
git clone https://github.com/vettid/vettid-agent && cd vettid-agent
scripts/verify-release v0.2.0 vettid-agent-v0.2.0-linux-amd64
```

`scripts/verify-release` downloads `SHA256SUMS` and `SHA256SUMS.sig`
into `./vettid-agent-v0.2.0`, checks the signature with `ssh-keygen -Y
verify` against the release key in
[release/allowed_signers](release/allowed_signers) (namespace
`vettid-agent-release`), checks that the signed file names the release
and its commit (and that commit is the tag's, if you have fetched the
tag), and only then downloads the files you name (all of them if you
name none) and checks their hashes. It exits non-zero, saying why, on
any failure. `-l DIR` checks files you downloaded yourself. On a Mac it
also checks the macOS app's Developer ID signature and notarization
(`codesign`, `spctl`).

The release key is also published on vettid.org: compare its
fingerprint with the one `verify-release` prints. Without the script:

```sh
ssh-keygen -Y verify -f release/allowed_signers -I vettid-release \
  -n vettid-agent-release -s SHA256SUMS.sig <SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS                          # Linux
grep -v '^#' SHA256SUMS | shasum -a 256 -c --ignore-missing       # macOS
```

`SHA256SUMS` begins with one comment line,
`# vettid-agent-release/<version>/<commit>` (the stamp that
`vettid-agent version` prints), which binds the signature to the tag
and its commit; `sha256sum -c` skips it.

Then, to check that the binaries are what the source builds, rebuild
them:

```sh
scripts/verify-reproducible v0.2.0 vettid-agent-v0.2.0/SHA256SUMS
```

`scripts/verify-reproducible` clones the repository into a new temporary
directory and checks out the tag. It first prints how the tag's
`scripts/` differ from yours, so you can read what the tag's build script
does differently, then runs that tag's own `scripts/build-release` there
with a fresh build cache (`-m` also uses a fresh module cache, which
downloads the toolchain and every module again). It then uses your
checkout's own tools, not the tag's: it hashes the rebuilt binaries
itself, checks them with your checkout's
`scripts/check-release-binaries`, on Linux amd64 and arm64 runs the
binary for your machine and checks that `version` names the tag and its
commit, and compares the hashes with the given `SHA256SUMS`: the same
files and the same hashes, nothing more and nothing less. Only the
macOS app's line is left out (below), and it says so. It exits
non-zero on any difference.

The tag's build script runs as you, with your files within reach. Run
the verification in a container or a throwaway VM rather than on a
machine whose data matters.

### Signing and publishing

The release workflow
([.github/workflows/release.yml](.github/workflows/release.yml)) builds
every version tag twice, on an amd64 and an arm64 runner, requires
identical output, requires the tag to be annotated, signed with a key
in `release/allowed_signers` (`scripts/verify-tag`) and verified by
GitHub, and creates a **draft** GitHub release with the **unsigned**
binaries and `SHA256SUMS`. The owner then runs one command on their own
Mac, `scripts/sign-release v0.2.0`: it checks the tag's signature against
`release/allowed_signers`, checks that the draft came from the workflow's
run for that tag, rebuilds the tag and requires byte-identical binaries,
builds, signs and notarizes the macOS app, writes and signs
`SHA256SUMS` with the release key, checks the result, uploads it, and
publishes after a confirmation, checking the release's assets again
right before and right after publishing (a release that differs goes
back to being a draft). When the release is published, the
workflow checks the signature once more. The steps, the one-time setup
and the formats are in [docs/RELEASING.md](docs/RELEASING.md).

No CI system or other third party holds a VettID signing key, an Apple
certificate or notarization credentials: the release key stays with the
owner, on a YubiKey (an offline file key is the fallback), and signing
happens on the owner's machine. Turning on GitHub's immutable releases
for the repository is recommended (docs/RELEASING.md). The connector does not update itself. Pull requests
run the same two builds and comparison as a dry run.

### macOS and Windows binaries

The macOS app, `vettid-agent-<version>-darwin-arm64.zip`, holds
`vettid-agent.app` (Apple silicon); run the connector as
`vettid-agent.app/Contents/MacOS/vettid-agent`. Only this signed app can
use the Keychain (see "Keys at rest on macOS"). It is built with cgo by
`scripts/build-macos-app` on the owner's Mac and **is not
reproducible**: the Mac's C toolchain and SDK reach the binary. It is
checked by the owner's Developer ID signature, Apple's notarization and
its line in the signed `SHA256SUMS` instead; `verify-reproducible` does
not compare it.

Windows binaries are not Authenticode-signed yet: the owner deferred
Windows signing (2026-10-18) until the VettID business entity exists.
The Windows binary is the reproducible one in `SHA256SUMS`; Smart App
Control may refuse to run it.

## License

AGPL-3.0; see [LICENSE](LICENSE). Contributions: see
[CONTRIBUTING.md](CONTRIBUTING.md).
