# Domain-member test kit (AGENT-PLAN §6 A5.5)

One run of the installer's domain-member check (a domain member checked
against its own token, by a one-shot SYSTEM service) on a real domain:
one domain controller (`vt.lab`) and one member computer (`VTMEMBER`),
throwaway, in an AWS **staging** account. Not yet run against AWS:
`stack.yaml` passes `cfn-lint`, the shell scripts pass `shellcheck`, and
the PowerShell scripts parse in Windows PowerShell 5.1. Nothing more has
been tried.

## What it makes

- **A network of its own:** a VPC with one private subnet. It has no
  internet gateway, no NAT and no peering, so it can reach nothing else
  in the account. The machines can reach each other, the S3 gateway
  endpoint and the Systems Manager endpoints (ssm, ssmmessages,
  ec2messages), and nothing else.
- **No way in:** no key pair, no open port, no public address, and no
  sessions. The machines' role has no data-channel permission, so
  Session Manager can't reach them even where it is allowed. The kit
  sends **one Run Command per `run.sh`**: the runner. `up.sh` and
  `down.sh` send none; the machines set themselves up from their user
  data.
- **Their role:** only what the SSM agent needs for Run Command, plus
  each machine's own part of the bucket and of the password
  parameters. It does not use `AmazonSSMManagedInstanceCore`, which can
  read every parameter in the account.
- **Two machines, Windows Server 2025 (license included):** the DC is a
  t3.medium and the member a t3.large. Disks are encrypted gp3, IMDSv2
  only.
- **A private bucket,** reachable only through the lab's endpoint and by
  the operator, for four things: the scripts, the one-time domain-join
  file (deleted once used), the test build, and the results. Its objects
  expire after 2 days.
- **Password parameters (SecureString),** under `/vtlab/<stack>/pw/`. The
  DC may write them and the member may read them, nothing else.
- **They end by themselves:** each machine shuts itself down at the end
  time, and shutdown terminates it. An EventBridge Scheduler entry also
  terminates both at that time, in case Windows hangs. The default end is
  24 hours after `up.sh` (`--hours` changes it).
- **Everything goes with one command:** `down.sh` deletes the parameters,
  empties the bucket and deletes the stack. It then lists anything still
  there: machines, disks, network interfaces, endpoints, the VPC,
  parameters, the bucket, schedules, roles and policies.

**Passwords** are generated on the DC: 24 random bytes per account. Each
is set in AD and stored only as its SecureString parameter. They are
never printed, logged, put in results or shown. The member reads them
into memory to make the sign-ins a case needs. The member's own two local
accounts are made in the runner's memory and removed at its end. The DSRM
password is discarded.

## Running it

From Linux, with bash, the AWS CLI v2, GNU date and `sha256sum`:

```sh
./up.sh   --profile P --account ACCOUNT_ID       # refuses if the profile reaches another account; prints the stack name
./run.sh  --profile P --stack vtlab-xxxxxx --build DIR \
          --agent-sha256 HEX --launcher-sha256 HEX
./down.sh --profile P --stack vtlab-xxxxxx
```

- **Room first:** `up.sh` checks there is room for one more VPC and 4
  more running on-demand vCPUs before it makes anything.
- **The build** in `DIR` is a release-shape Windows build
  (`GOOS=windows go build ./cmd/vettid-agent`, and the launcher built
  with `-ldflags -H=windowsgui`), not the `runtest` build. It is named
  by its two sha256 hashes. `run.sh` checks them before uploading, and
  the member checks them again before running anything. A mismatch
  stops the run.
- **Results** land in `results/<time>/` beside the scripts (ignored by
  git):
- `results.csv`: one row per case. It gives the expected outcome, the
  result, whether it matched, the exit code, the text shown, what was
  there while installed, and what was left after uninstall.
- `tokens.json`: the token comparison and its agreement with the check (case 30).
- `runner.log`: step names only.

Results hold no password. They do hold the texts install shows and the
test accounts' SIDs.

## The cases

The installer is the local administrator `vtlocaladm`, run with its full
token as a consent prompt gives it. Each install case installs a pairing
for one account, records the outcome and what is there, and uninstalls
when it installed. Cases run in this order.

| # | Member | Set-up | Expected |
|---|---|---|---|
| 1 | `VTLAB\vt-upn` | UPN `upn.differs@vt.lab`: its name part is not the account's name | installs. The first case: the logon is made with `DOMAIN\name`'s two halves, where Windows documents a UPN |
| 2 | `VTLAB\vt-upnsfx` | UPN `vt-upnsfx@corp.example`, a second suffix | installs |
| 3 | `VTLAB\vt-std` | Domain Users only | installs; no check service afterwards |
| 4 | `VTLAB\vt-ladm` | itself in the member's Administrators | refused: administrator |
| 5 | `VTLAB\vt-g1` | global group VT-LocalAdmins in Administrators | refused: administrator |
| 6 | `VTLAB\vt-nest` | VT-Inner (global) in VT-Outer (universal) in Administrators | refused: administrator. A lookup by name sees only direct members |
| 7 | `VTLAB\vt-dl` | domain-local VT-DomLocal in Administrators | refused: administrator |
| 8 | `VTLAB\vt-dadm` | Domain Admins (in Administrators by the join) | refused: administrator |
| 9 | `VTLAB\vt-backup` | VT-Backup in the member's Backup Operators | refused: a right |
| 10 | `VTLAB\vt-debug` | VT-Debug given SeDebugPrivilege on the member | refused: a right |
| 11 | `VTLAB\vt-rdu` | VT-RDP in Remote Desktop Users | installs |
| 12 | `VTLAB\vt-prot` | Protected Users | recorded; installs, I expect |
| 13 | `VTLAB\vt-off` | disabled | refused: "the account is disabled" |
| 14 | `VTLAB\vt-hours` | no logon hours | recorded; refused, outside its logon hours, I expect |
| 15 | `VTLAB\vt-expired` | expired yesterday | refused: "the account has expired" |
| 16 | `VTLAB\vt-denynet` | denied access to the member from the network (the S4U logon is a network logon) | refused: "may not access this computer from the network" |
| 17 | `VTLAB\vt-denyloc` | denied local sign-in on the member | recorded; installs, I expect |
| 18 | `VTLAB\vt-std` | INTERACTIVE put in Backup Operators for this case | refused: a right, through Backup Operators |
| 19 | `vt-std@vt.lab` | named by UPN | recorded |
| 20 | `vtlocalstd` | a local standard account | installs, by the local path (no check service) |
| 21 | `VTLAB\vt-std` | installed by `VTLAB\vt-inst`, a domain account in Administrators | installs |
| 22 | `VTLAB\vt-std` | the controller blocked by the member's firewall, SYSTEM's tickets purged | refused: "no domain controller could be reached"; nothing left |
| 23 | `VTLAB\vt-std` | the same, retried with the controller reachable again | installs |
| 24 | `VTLAB\vt-std` | the member's clock 10 minutes fast | recorded; refused, I expect |
| 25 | `VTLAB\vt-std` | installed, then put in Administrators, then `install --upgrade` | refused: "no longer passes install's checks"; the old files back |
| 26 | `VTLAB\vt-std` | a leftover check service (`vettid-agent-member-check-` and 16 hex digits) as an interrupted install leaves it | `status` names it; the install removes it and installs |
| 27 | `VTLAB\vt-std` | a foreign service under such a name | refused, naming it ("left alone"); it is not touched |
| 28 | `VTLAB\vt-std` | `status --name` as the member, ordinary token | "Not paired" |
| 29 | `VTLAB\vt-rdu` | `status --name` as another domain user | refused |
| 30 | 15 accounts | the S4U token (what the check reads) against real interactive and batch sign-ins, the full half of a split token | per account: the groups (deny-only marked) and privileges only a real sign-in has, any of them in Administrators, and whether the full sign-in token is an administrator's or holds a refused privilege. `*_agrees` compares that with the check's decision: it must be "refused" for such a token (nested and domain-local groups, deny-only groups, restricted rights), and not a refusal as administrator or for a right otherwise |

For every case that installed, after uninstall: no services, no folders,
no `vtdr-*` accounts. Each check leaves one event 7024 in the member's
System log; that is expected.

**Not covered:**
- Entra ID: refused before any logon; there is no tenant here.
- SID history and trusts between forests: SID history can only be
  given from another forest's account, which needs a second forest (one
  more controller, about $3.20 a day, and a trust).
- A roaming profile.
- Windows 11 as the member: EC2 has no license-included Windows 11.
- Killing an install partway through: the check takes a fraction of a
  second, so that race is left to CI's held-check test. Case 26 covers
  the leftover it would leave.

## Cost of one day (us-east-1, on demand)

| Item | Per hour | 24 h |
|---|---|---|
| DC t3.medium: $0.0416 instance + 2 vCPU × $0.046 Windows license | $0.134 | $3.21 |
| Member t3.large: $0.0832 + 2 × $0.046 | $0.175 | $4.20 |
| Disks: 2 × 50 GB gp3 at $0.08 per GB-month | | $0.27 |
| Three interface endpoints at $0.01 an hour each | $0.03 | $0.72 |
| S3, parameters (standard), Scheduler, CloudFormation, data | | ≈ $0 |
| **Total** | | **≈ $8.40** (say under $10) |

There is no NAT gateway and no public IPv4 address, so neither is
charged. Where the figures come from:
- The $0.046 per vCPU-hour Windows license rate is from AWS's "Optimize
  CPUs for license-included instances" page.
- The base instance prices are the published Linux on-demand rates.
- The endpoint rate is from AWS's PrivateLink pricing example.
- The gp3 rate is from the EBS pricing page's example. That page names no
  region for it.

I could not read the Windows rows of the EC2 price table itself, so
check it in the Pricing Calculator before you ask.

## Known unknowns

- **The installer's token.** Install needs an elevated token ("full",
  as from a consent prompt). The runner gets it through a scheduled task
  with "run with highest privileges" and a stored password. If Windows
  gives that logon a token install doesn't accept, every case shows the
  same "not elevated" text, and the runner needs another way in. Case 1
  shows this at once.
- **Endpoint use by the SSM agent:** recent SSM agents may fetch Run
  Command messages over the ssmmessages control channel. The role allows
  only the control channel, so if a run never starts, check the agent's
  log on the member for refused calls.
- **The member-status cases** grant two accounts "log on as a batch job"
  for their duration only, and set it back after.
