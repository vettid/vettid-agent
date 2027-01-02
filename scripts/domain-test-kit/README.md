# Domain-member test kit (AGENT-PLAN §6 A5.5)

One run of the installer's domain-member check (a domain member checked
against its own token, by a one-shot SYSTEM service) on a real domain:
one domain controller (`vt.lab`) and one member computer (`VTMEMBER`),
throwaway, in an AWS **staging** account. Run once in full (2027-01-01):
its fixes are in; what that run found is under "Known unknowns". Besides,
`stack.yaml` passes `cfn-lint`, the shell scripts pass `shellcheck` and
their tests against a stand-in AWS CLI (`test/test.sh`, below), and
`test/runner-rules.ps1` checks the PowerShell scripts parse, their C#
helpers compile and the runner's rules hold, in Windows PowerShell 5.1.

## What it makes

- **A network of its own:** a VPC with one private subnet. It has no
  internet gateway, no NAT and no peering, so it can reach nothing else
  in the account. The machines can reach each other, the S3 gateway
  endpoint (whose policy allows the lab's own bucket only) and the
  Systems Manager endpoints (ssm, ssmmessages, ec2messages), and nothing
  else.
- **No way in:** no key pair, no open port, no public address, and no
  sessions. The machines' role has no data-channel permission, so
  Session Manager can't reach them even where it is allowed. The kit
  sends **one Run Command per `run.sh`**: the runner. `up.sh` and
  `down.sh` send none; the machines set themselves up from their user
  data.
- **Their role:** only what the SSM agent needs for Run Command, plus
  each machine's own part of the bucket and of the password
  parameters. It does not use `AmazonSSMManagedInstanceCore`, which can
  read every parameter in the account, and has no compliance or package
  reports. The document reads (`ssm:GetDocument` and the like) are the
  agent's usual ones: they can read the account's SSM documents, nothing
  of another machine.
- **Two machines, Windows Server 2025 (license included):** the DC is a
  t3.medium and the member a t3.large. Disks are encrypted gp3, IMDSv2
  only.
- **A private bucket** for the scripts, the one-time domain-join file
  (deleted once used), the two test builds, the machines' logs
  (`status/`) and the results. Its objects can be read or written only
  through the lab's endpoint or by the operator's role (the IAM ARN of
  the role `up.sh` runs as, path included); the bucket itself and its
  policy can always be deleted. Its objects expire after 2 days.
- **Password parameters (SecureString),** under `/vtlab/<stack>/pw/`. The
  DC may write them and the member may read them, nothing else.
- **They end by themselves:** each machine shuts itself down at the end
  time, and shutdown terminates it. An EventBridge Scheduler entry also
  terminates both at that time, in case Windows hangs. The default end is
  24 hours after `up.sh` (`--hours`, 1 to 48, changes it). **The
  endpoints, the bucket and the parameters stay until `down.sh`:** the
  endpoints go on costing about $0.72 a day.
- **Everything goes with one command:** `down.sh` deletes the parameters,
  empties the bucket and deletes the stack. It then lists anything still
  there: machines, disks, network interfaces, endpoints, the VPC,
  parameters, the bucket, schedules, roles and policies. It says
  "gone" only when every check ran: a check that fails (an expired
  login, a wrong profile or region) is listed as not checked, and it
  exits 1. If no stack of that name was there at the start, it says so
  and exits 1 too: a mistyped name must not read as a lab removed.

**Passwords** are generated on the DC: 24 random bytes per account. Each
is set in AD and stored only as its SecureString parameter. They are
never printed, logged, put in results or shown. The member reads them
into memory to make the sign-ins a case needs. The member's own two local
accounts are made in the runner's memory and removed at its end. The DSRM
password is discarded.

## Running it

From Linux, with bash, the AWS CLI v2, GNU date and `sha256sum`:

```sh
./up.sh   --profile P --account ACCOUNT_ID       # prints the stack name first
./run.sh  --profile P --account ACCOUNT_ID --stack vtlab-xxxxxx \
          --build DIR --agent-sha256 HEX --launcher-sha256 HEX \
          --build2 DIR2 --agent2-sha256 HEX --launcher2-sha256 HEX
./down.sh --profile P --account ACCOUNT_ID --stack vtlab-xxxxxx
```

Each refuses if the profile reaches another account than `--account`,
or if its login does not work.

- **Room first:** `up.sh` checks there is room for one more VPC and 4
  more running on-demand vCPUs, plus a margin of 8 (`--margin-vcpus`)
  for a staging host replaced that day, before it makes anything. Better
  still, no staging release while the lab is up.
- **The builds.** The commit under test is main at `80c07d2c`, which
  holds the domain-member check, its take-over groups and the checks of
  a Microsoft account's SID. `DIR` is a release-shape Windows build
  of it, not the `runtest` build, with these file names:

  ```sh
  GOOS=windows GOARCH=amd64 go build -o DIR/vettid-agent.exe ./cmd/vettid-agent
  GOOS=windows GOARCH=amd64 go build -ldflags -H=windowsgui -o DIR/vettid-agent-launcher.exe ./cmd/vettid-agent-launcher
  ```

  `DIR2` is the same commit built again, with the same Go version, and
  another release stamp, so that its program has another hash (the
  launcher may be the same file); `<commit>` is the full 40-character
  commit:

  ```sh
  GOOS=windows GOARCH=amd64 go build -ldflags "-X main.releaseStamp=vettid-agent-release/labtest2/<commit>" -o DIR2/vettid-agent.exe ./cmd/vettid-agent
  cp DIR/vettid-agent-launcher.exe DIR2/
  ```

  `GOARCH=amd64` matters on an ARM computer: the lab's machines are
  x86-64. The upgrade case
  upgrades from the first to the second, and only with two hashes can
  the put-back of the old files be seen. Each file is named by its
  sha256. `run.sh` checks them before uploading, and the member checks
  them again before running anything. A mismatch stops the run.
- **Waiting:** `run.sh` waits for both machines' "ready" markers, at
  most `--ready-minutes` (90). If either machine's set-up fails, or the
  time runs out, it shows the machines' logs and errors (they upload
  them to `status/` at each stage) and runs nothing.
- **Results** land in `results/<run id>/` beside the scripts (ignored by
  git). The runner saves them after every case, so a run that stops
  part way keeps what it did; `run.sh` says so, and shows the runner's
  own error output when it ends badly. A case that fails with an error
  is recorded as `ERROR` (with every column kept for the other rows)
  and the next one runs; a run that stops outside a case exits 1 and
  writes no `done` marker. Whatever the run changes
  on the member (a firewall rule, the clock, group members, user rights)
  is put back at its end, each step by itself, and a second run starts by putting back what
  an earlier one left.
  - `results.csv`: one row per case. It gives the expected outcome, the
    result, whether it matched, the exit code, the text shown, what was
    there while installed, and what was left after uninstall.
  - `tokens.json`: the token comparison, per account. Its verdict is the
    `token-comparison` row of `results.csv`.
  - `runner.log`: step names only.

**During and after a run:**
- Log in just before `run.sh`. If `run.sh` is interrupted, or the login
  ends while it waits, the runner goes on by itself on the member. Don't
  start `run.sh` again: that would send a second Run Command and run two
  runners at once. Log in again and fetch the results yourself:
  `aws s3 cp s3://<bucket>/results/<run id>/ results/<run id>/ --recursive`.
  `run.sh` prints the run id when it starts; the bucket is the stack's
  output `Bucket`.
- Fetch the results before `down.sh`: it empties the bucket.
- If the runner stops outside a case (`run.sh` says it did not finish,
  and there is no `done`), the reason is only in
  `results/<run id>/runner.log`, its last line.
- If `down.sh` lists something as left or not checked, run it again.

Results hold no password. They do hold the texts install shows and the
test accounts' SIDs.

**Mails.** The one Run Command sends one "VaultHostAccess" security mail.
The roles, policies and bucket policy are made and deleted with the
operator's own login, which the account's audit rules report as changes
outside a deploy: about 11 at `up.sh` (CreateRole, AttachRolePolicy,
PutRolePolicy, PutBucketPolicy and the like) and 4 or more at `down.sh`
(DeleteRole, DeleteBucketPolicy and the like).

**Tests of the scripts:** `test/test.sh` runs `up.sh`, `run.sh` and
`down.sh` against `test/aws`, a stand-in for the AWS CLI: a working
login, an expired one, a wrong account, a bad `--hours`, a copy or a
deployment that fails half way, a deletion not confirmed, a check that
fails, a machine whose set-up failed, a runner that failed, and builds
with the wrong or the same hash, and a stack name that isn't there. CI
runs it. `test/runner-rules.ps1` (Windows PowerShell 5.1, any Windows
computer) gives the runner's verdict rules and its token-comparison
summary, taken from `runner.ps1` itself, made-up outcomes.

## The cases

The installer is the local administrator `vtlocaladm`, run with its full
token as a consent prompt gives it. Each install case installs a pairing
for one account, records the outcome and what is there, and uninstalls
when it installed. Cases run in this order.

A row **matches** only when all of it holds: for "installs", the install
passed and, after the uninstall, nothing of the pairing is left (no
service, folder, configuration or `vtdr-*` account). The uninstall may
exit 1 for one thing only: when the service account's profile is the
only thing it lists as left, which Windows may hold for a while
(uninstall waits about 2 minutes for it); that is expected and named in
the row's note. For a refusal: the exit is not 0,
the text has the refusal's words, and nothing is left.

| Case | Member | Set-up | Expected |
|---|---|---|---|
| upn-differs | `VTLAB\vt-upn` | UPN `upn.differs@vt.lab`: its name part is not the account's name | installs. The first case: the logon is made with `DOMAIN\name`'s two halves, where Windows documents a UPN |
| upn-suffix | `VTLAB\vt-upnsfx` | UPN `vt-upnsfx@corp.example`, a second suffix | installs |
| name-is-upn-prefix | `VTLAB\vt-a` (UPN `a.real@vt.lab`) | `vt-b`, in VT-LocalAdmins, has the UPN `vt-a@vt.lab` | installs; never checked as `vt-b` (a refusal as administrator would say it was) |
| std | `VTLAB\vt-std` | Domain Users only | installs; no check service afterwards |
| direct-admin | `VTLAB\vt-ladm` | itself in the member's Administrators | refused: administrator |
| group-admin | `VTLAB\vt-g1` | global group VT-LocalAdmins in Administrators | refused: administrator |
| nested-admin | `VTLAB\vt-nest` | VT-Inner (global) in VT-Outer (universal) in Administrators | refused: administrator. A lookup by name sees only direct members |
| domlocal-admin | `VTLAB\vt-dl` | domain-local VT-DomLocal in Administrators | refused: administrator |
| domain-admins | `VTLAB\vt-dadm` | Domain Admins (in Administrators by the join) | refused: administrator |
| backup-operators | `VTLAB\vt-backup` | VT-BackupOps in the member's Backup Operators | refused: a right |
| debug-right | `VTLAB\vt-debug` | VT-DebugRight given SeDebugPrivilege on the member | refused: a right |
| docker-users-group | `VTLAB\vt-dock` | global group VT-Docker in the member's own docker-users (made by `member.ps1` where Docker isn't installed) | refused: "is in the group docker-users on this computer", through one of its groups |
| rdp-users | `VTLAB\vt-rdu` | VT-RDP in Remote Desktop Users | installs |
| protected-users | `VTLAB\vt-prot` | Protected Users | recorded; installs, I expect |
| disabled | `VTLAB\vt-off` | disabled | refused: "the account is disabled" |
| no-logon-hours | `VTLAB\vt-hours` | no logon hours | recorded; refused, outside its logon hours, I expect |
| expired | `VTLAB\vt-expired` | expired yesterday | refused: "the account has expired" |
| locked-out | `VTLAB\vt-locked` | locked out just before (six wrong passwords; the lab's threshold is 5) | refused: "the account is locked out" |
| deny-network | `VTLAB\vt-denynet` | denied access to the member from the network (the S4U logon is a network logon) | refused: "may not access this computer from the network" |
| deny-local | `VTLAB\vt-denyloc` | denied local sign-in on the member | recorded; installs, I expect |
| interactive-in-backup | `VTLAB\vt-std` | INTERACTIVE put in Backup Operators for this case | refused: a right, through Backup Operators |
| upn-name | `vt-std@vt.lab` | named by UPN | recorded |
| local-std | `vtlocalstd` | a local standard account | installs, by the local path (no check service) |
| installer-domain | `VTLAB\vt-std` | installed by `VTLAB\vt-inst`, a domain account in Administrators | installs |
| dc-unreachable | `VTLAB\vt-std` | the controller blocked by the member's firewall, SYSTEM's tickets purged | refused: "no domain controller could be reached"; nothing left |
| dc-back | `VTLAB\vt-std` | the same, retried with the controller reachable again | installs |
| dc-unreachable-upgrade | `VTLAB\vt-std` | installed and its service started; then the controller blocked, SYSTEM's tickets purged, and `install --upgrade` with the second build | refused: "no domain controller could be reached", before anything is stopped: the service still running as the same process with the same start, the program the first build's, no file in its folder renamed. Needs a build in which an upgrade asks for a domain controller first (`cdefa764` and later; at `5a3e3076` it reads NO) |
| upgrade-refused | `VTLAB\vt-upg` | installed with the first build; then VT-Later, a group it is in, put in Administrators (which only the token check sees, after the files are swapped); `install --upgrade` with the second build | refused: administrator, "its program is as it was"; the renames in its folder show the program swapped in and put back after; both installed files have the first build's hashes again; the service's start is not disabled, and it starts |
| repair-refused | `VTLAB\vt-upg` | VT-Later in Administrators again; `install --repair` with the installed program | refused: administrator, "no password or file was changed"; the program's hash unchanged |
| repair-passes | `VTLAB\vt-upg` | VT-Later out again; `install --repair` | "Repaired pairing" |
| upgrade-uninstall | `VTLAB\vt-upg` | the upgrade cases' pairing uninstalled | nothing left |
| leftover-check-service | `VTLAB\vt-std` | installed; a leftover check service made with `New-Service` exactly as the connector makes it (its stored command line checked); `status --name`; uninstall; then another leftover and another install | `status` names the leftover; uninstall removes it; the next install removes the other and installs |
| foreign-check-name | `VTLAB\vt-std` | a foreign service under a check's name | refused, naming it ("left alone"); it is still there |
| sign-in-rights | 17 accounts | the 17 accounts of the token comparison given "log on as a batch job" and "as a service" on the member, for the comparison (put back at the end) | done; not a check of the connector |
| member-status | `VTLAB\vt-std` | `status --name` as the member, ordinary token, signed in interactively | exit 0, "Not paired." |
| other-user-status | `VTLAB\vt-rdu` | `status --name` as another domain user | refused by the connector itself (its "vettid-agent status:" text), telling nothing of the pairing |
| clock-10min-fast | `VTLAB\vt-std` | the member's clock 10 minutes fast; set back by a stopwatch afterwards, and checked to be within a minute | recorded; refused, I expect |
| token-comparison | 17 accounts | the S4U token against real interactive, batch and service sign-ins, the full half of a split token; the accounts are given "log on as a batch job" and "as a service" for this only | every decision agrees, and every sign-in that should work is shown (see below) |

**The token comparison** (`tokens.json`), per account: the groups
(deny-only marked) and privileges only a real sign-in has, any of them in
Administrators, and whether the full sign-in token is an administrator's,
holds a refused privilege, or holds a group that can take over the
computer (`<kind>_takeover`: Hyper-V Administrators, S-1-5-32-578, or the
member's own docker-users). `<kind>_agrees` compares that with the
check's decision: for such a token the check must have refused with the
text for one of those it has (administrator, a right, or "is in the
group … on this computer"); for any other token it must have
installed. `vt-denynet` and `vt-prot` are named exceptions (`n/a`): the
network sign-in is denied to the one, and Protected Users may refuse the
S4U logon. A sign-in that fails is `<kind>_shown: no`, never agreement.
The `token-comparison` row says NO when any decision disagrees, when a
sign-in is not shown other than those expected to fail (vt-denyloc's
interactive one; vt-prot's batch and service ones), when an account's
S4U token could not be made (the two exceptions aside), or when an
account's install case did not run (vt-inst is never a member).
The S4U token here is made by the account's UPN (`WindowsIdentity`'s
way); the connector's own logon gives the name's two halves, which the
install cases test. In a service sign-in, `SeImpersonatePrivilege` is
not counted as a refused privilege when the token has the group SERVICE
(S-1-5-6): Windows gives it to every account a service runs under
(`service_impersonate_by_service` records it). Any other refused
privilege there counts.

Each check leaves one event 7024 in the member's System log; that is
expected.

**Not covered:**
- Entra ID: refused before any logon; there is no tenant here.
- SID history and trusts between forests: SID history can only be
  given from another forest's account, which needs a second forest.
- A roaming profile.
- A domain account linked to a Microsoft account, or a Microsoft
  account's SID in a group or holding a right: neither can be made
  without the internet sign-in; unit tests cover the texts.
- Windows 11 as the member: EC2 has no license-included Windows 11.
- Killing an install partway through: the check takes a fraction of a
  second, so that race is left to CI's held-check tests. The leftover
  case covers what it would leave.

## Cost of one day (us-east-1, on demand)

| Item | Per hour | 24 h |
|---|---|---|
| DC t3.medium, Windows | about $0.0602 | $1.44 |
| Member t3.large, Windows | about $0.1111 | $2.67 |
| Disks: 2 × 50 GB gp3 at $0.08 per GB-month | | $0.26 |
| Three interface endpoints at $0.01 an hour each | $0.03 | $0.72 |
| S3, parameters (standard), Scheduler, CloudFormation, data | | ≈ $0 |
| **Total** | | **≈ $5.10** (say under $10) |

T3 CPU credits under steady load may add a few dollars. There is no NAT
gateway and no public IPv4 address, so neither is charged. The Windows
T3 rates are AWS's published ones as quoted in its T3 announcement; I
could not read the EC2 price table itself, so check them in the Pricing
Calculator before you ask. After the machines end, the endpoints go on
costing $0.72 a day until `down.sh`.

## Known unknowns

- **The tokens the runner starts with.** Every start signs the account
  in interactively, as at the console, so that its token has INTERACTIVE
  as a person's has. Install needs an elevated token ("full", as from a
  consent prompt): the runner takes the full half of the token User
  Account Control splits (elevation type Full, measured in the first
  run). A scheduled task with "run with highest privileges" gave type
  Default, which the connector refuses; and a batch sign-in has no
  INTERACTIVE, without which a member may not list the services, so
  `status` failed. If Windows stops splitting the administrator's token,
  every elevated case ends with an error that says so.
- **Endpoint use by the SSM agent:** recent SSM agents may fetch Run
  Command messages over the ssmmessages control channel. The role allows
  only the control channel, so if a run never starts, check the agent's
  log on the member for refused calls.
- **Who runs the user data:** EC2Launch runs it as the local
  administrator when it generates a random password, otherwise as
  SYSTEM. Each machine's log says which. After the promotion, EC2Launch
  didn't run it on the controller at all; so stage 1 registers a task
  (`vtlab-boot`) that runs the copy of `dc.ps1` on disk as SYSTEM at
  boot, removed after stage 2. Only one run goes at a time (a mutex): if
  both start, the second ends at once.
- **Restarts:** the machines restart with `shutdown.exe /r`;
  `Restart-Computer` failed on the member right after its offline join.
- **The domain's second boot:** the controller fetches its script again
  before stage 2 adds the DNS forwarder. If the promotion set none, the
  fetch fails without DNS: after 5 minutes the bootstrap uses the copy
  already on disk, whose stage 2 adds the forwarder, and the logs reach
  `status/` again.
- **AWS's own buckets:** the S3 endpoint lets the machines reach the
  lab's bucket only, so the SSM agent cannot update itself from AWS's
  buckets during the day. Run Command needs no S3; an agent too old for
  the control channel would show in its log as above.
