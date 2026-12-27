#!/usr/bin/env bash
# Runs the cases (README.md) on the lab's member computer: waits for both
# machines to be ready (markers in the bucket, no command), checks both
# builds against the hashes given, puts them in the bucket, and runs
# runner.ps1 as ONE Run Command. Fetches the results into
# ./results/<run id>/ beside this script.
#
#   run.sh --profile P --account ACCOUNT_ID --stack vtlab-xxxxxx \
#          --build DIR --agent-sha256 HEX --launcher-sha256 HEX \
#          --build2 DIR --agent2-sha256 HEX --launcher2-sha256 HEX \
#          [--region us-east-1] [--ready-minutes 90]
#
# DIR holds vettid-agent.exe and vettid-agent-launcher.exe; each must have
# the hash given, here and again on the machine, or nothing runs. The
# second build is the same commit built again with another release stamp
# (README.md), so that the upgrade case can see its old files put back.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
region=us-east-1 profile='' account='' stack='' build='' asha='' lsha='' build2='' asha2='' lsha2='' ready=90
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$2; shift 2 ;;
    --account) account=$2; shift 2 ;;
    --stack) stack=$2; shift 2 ;;
    --build) build=$2; shift 2 ;;
    --agent-sha256) asha=$2; shift 2 ;;
    --launcher-sha256) lsha=$2; shift 2 ;;
    --build2) build2=$2; shift 2 ;;
    --agent2-sha256) asha2=$2; shift 2 ;;
    --launcher2-sha256) lsha2=$2; shift 2 ;;
    --region) region=$2; shift 2 ;;
    --ready-minutes) ready=$2; shift 2 ;;
    *) echo "run.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ $stack =~ ^vtlab-[0-9a-f]{6}$ ]] || { echo "run.sh: --stack is a lab stack name (vtlab-xxxxxx)" >&2; exit 2; }
for h in "$asha" "$lsha" "$asha2" "$lsha2"; do
  [[ $h =~ ^[0-9a-f]{64}$ ]] || { echo "run.sh: the four --*-sha256 are lowercase sha256 hex" >&2; exit 2; }
done
[ "$asha" != "$asha2" ] || { echo "run.sh: --build2's program has --build's hash; build it again with another stamp (README.md)" >&2; exit 2; }
[ -n "$profile" ] && [ -n "$account" ] && [ -d "$build" ] && [ -d "$build2" ] ||
  { echo "run.sh: --profile, --account, --build DIR and --build2 DIR are needed" >&2; exit 2; }
case $ready in ''|*[!0-9]*) echo "run.sh: --ready-minutes is a whole number" >&2; exit 2 ;; esac
aws() { command aws --profile "$profile" --region "$region" "$@"; }

got=$(aws sts get-caller-identity --query Account --output text) || { echo "run.sh: the profile's login does not work (expired?); nothing run" >&2; exit 1; }
[ "$got" = "$account" ] || { echo "run.sh: the profile reaches account $got, not $account; nothing run" >&2; exit 1; }

check() {
  local got
  got=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$got" = "$2" ] || { echo "run.sh: $1 is $got, not $2; nothing run" >&2; exit 1; }
}
check "$build/vettid-agent.exe" "$asha"
check "$build/vettid-agent-launcher.exe" "$lsha"
check "$build2/vettid-agent.exe" "$asha2"
check "$build2/vettid-agent-launcher.exe" "$lsha2"

out() {
  aws cloudformation describe-stacks --stack-name "$stack" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
bucket=$(out Bucket) member=$(out MemberId)
[[ $region =~ ^[a-z0-9-]+$ && $bucket =~ ^[a-z0-9.-]+$ && $member =~ ^i-[0-9a-f]+$ ]] ||
  { echo "run.sh: unexpected region, bucket or machine ($region, $bucket, $member)" >&2; exit 1; }

# What the machines said about themselves: their logs and any error.
show_status() {
  local k
  for k in dc-error member-error dc.log member.log dc-bootstrap.log member-bootstrap.log; do
    if aws s3api head-object --bucket "$bucket" --key "status/$k" >/dev/null 2>&1; then
      echo "---- status/$k (last 30 lines)"
      aws s3 cp "s3://$bucket/status/$k" - | tail -n 30
    fi
  done
}

deadline=$(( $(date +%s) + ready * 60 ))
for s in dc-ready member-ready; do
  until aws s3api head-object --bucket "$bucket" --key "status/$s" >/dev/null 2>&1; do
    for e in dc-error member-error; do
      if aws s3api head-object --bucket "$bucket" --key "status/$e" >/dev/null 2>&1; then
        echo "run.sh: a machine failed its set-up; nothing run" >&2; show_status; exit 1
      fi
    done
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo "run.sh: $s not there after $ready minutes; nothing run" >&2; show_status; exit 1
    fi
    echo "waiting for $s"; sleep 60
  done
done

runid=$(date -u +%Y%m%dT%H%M%S)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')
aws s3 cp "$build/vettid-agent.exe" "s3://$bucket/build/vettid-agent.exe" --only-show-errors
aws s3 cp "$build/vettid-agent-launcher.exe" "s3://$bucket/build/vettid-agent-launcher.exe" --only-show-errors
aws s3 cp "$build2/vettid-agent.exe" "s3://$bucket/build2/vettid-agent.exe" --only-show-errors
aws s3 cp "$build2/vettid-agent-launcher.exe" "s3://$bucket/build2/vettid-agent-launcher.exe" --only-show-errors
aws s3 cp "$here/runner.ps1" "s3://$bucket/kit/runner.ps1" --only-show-errors

# Every value in the command is a checked name, region, id or hash: no
# quoting beyond JSON's is needed.
script="Read-S3Object -BucketName $bucket -Key kit/runner.ps1 -File C:\\\\vtlab\\\\runner.ps1 -Region $region | Out-Null; & C:\\\\vtlab\\\\runner.ps1 -Bucket $bucket -Region $region -Stack $stack -RunId $runid -AgentSha256 $asha -LauncherSha256 $lsha -Agent2Sha256 $asha2 -Launcher2Sha256 $lsha2; exit \$LASTEXITCODE"
params=$(printf '{"commands":["%s"],"executionTimeout":["7200"]}' "$script")
cmd=$(aws ssm send-command --instance-ids "$member" --document-name AWS-RunPowerShellScript \
  --parameters "$params" --timeout-seconds 600 --comment "vettid domain-member test $stack $runid" \
  --query Command.CommandId --output text)
echo "run $runid started as Run Command $cmd (the only one this run sends); it takes 30 to 90 minutes"
st=''
for _ in $(seq 1 130); do
  sleep 60
  st=$(aws ssm get-command-invocation --command-id "$cmd" --instance-id "$member" --query Status --output text 2>&1) || st="unreadable: $st"
  echo "runner: $st"
  case $st in Pending|InProgress|Delayed|unreadable*) ;; *) break ;; esac
done
if [ "$st" != Success ]; then
  echo "run.sh: the runner ended as $st; its last output:" >&2
  aws ssm get-command-invocation --command-id "$cmd" --instance-id "$member" \
    --query '[StandardOutputContent, StandardErrorContent]' --output text 2>&1 | tail -n 40 >&2 || true
fi

dest="$here/results/$runid"
mkdir -p "$dest"
aws s3 cp "s3://$bucket/results/$runid/" "$dest" --recursive --only-show-errors || true
if [ -e "$dest/hash-mismatch" ]; then
  echo "run.sh: the machine read a build other than the hashes given ($(cat "$dest/hash-mismatch")); nothing was run" >&2
  exit 1
fi
[ -s "$dest/results.csv" ] || { echo "run.sh: no results for run $runid (runner: $st)" >&2; exit 1; }
[ -e "$dest/done" ] || echo "run.sh: the runner did not finish; these are the cases it saved" >&2
echo "results: $dest (results.csv: every case with its text and what was left; tokens.json: the token comparison)"
python3 - "$dest/results.csv" <<'PY' || cat "$dest/results.csv"
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], encoding='utf-8-sig')))
cols = ['case', 'member', 'expected', 'result', 'matches', 'exit', 'left_after_uninstall']
w = {c: max(len(c), *(len(str(r.get(c) or '')[:40]) for r in rows)) for c in cols}
print('  '.join(c.ljust(w[c]) for c in cols))
for r in rows:
    print('  '.join(str(r.get(c) or '')[:40].ljust(w[c]) for c in cols))
print('cases not as expected:', sum(1 for r in rows if r.get('matches') in ('NO', 'ERROR')))
PY
[ "$st" = Success ] && [ -e "$dest/done" ]
