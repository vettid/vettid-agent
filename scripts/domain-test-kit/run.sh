#!/usr/bin/env bash
# Runs the cases (README.md) on the lab's member computer: waits for both
# machines to be ready (markers in the bucket, no command), checks the
# build against the hashes given, puts it in the bucket, and runs
# runner.ps1 as ONE Run Command. Fetches the results into
# ./results/<time>/ beside this script.
#
#   run.sh --profile P --stack vtlab-xxxxxx --build DIR \
#          --agent-sha256 HEX --launcher-sha256 HEX [--region us-east-1]
#
# DIR holds vettid-agent.exe and vettid-agent-launcher.exe; each must have
# the hash given, here and again on the machine, or nothing runs.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
region=us-east-1 profile='' stack='' build='' asha='' lsha=''
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$2; shift 2 ;;
    --stack) stack=$2; shift 2 ;;
    --build) build=$2; shift 2 ;;
    --agent-sha256) asha=$2; shift 2 ;;
    --launcher-sha256) lsha=$2; shift 2 ;;
    --region) region=$2; shift 2 ;;
    *) echo "run.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ $stack =~ ^vtlab-[0-9a-f]{6}$ ]] || { echo "run.sh: --stack is a lab stack name (vtlab-xxxxxx)" >&2; exit 2; }
[[ $asha =~ ^[0-9a-f]{64}$ && $lsha =~ ^[0-9a-f]{64}$ ]] || { echo "run.sh: --agent-sha256 and --launcher-sha256 are lowercase sha256 hex" >&2; exit 2; }
[ -n "$profile" ] && [ -d "$build" ] || { echo "run.sh: --profile and --build DIR are needed" >&2; exit 2; }
aws() { command aws --profile "$profile" --region "$region" "$@"; }

check() {
  got=$(sha256sum "$build/$1" | cut -d' ' -f1)
  [ "$got" = "$2" ] || { echo "run.sh: $1 is $got, not $2; nothing run" >&2; exit 1; }
}
check vettid-agent.exe "$asha"
check vettid-agent-launcher.exe "$lsha"

out() {
  aws cloudformation describe-stacks --stack-name "$stack" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
bucket=$(out Bucket) member=$(out MemberId)

for s in dc-ready member-ready; do
  until aws s3api head-object --bucket "$bucket" --key "status/$s" >/dev/null 2>&1; do
    echo "waiting for $s"; sleep 60
  done
done
aws s3 cp "$build/vettid-agent.exe" "s3://$bucket/build/vettid-agent.exe" --only-show-errors
aws s3 cp "$build/vettid-agent-launcher.exe" "s3://$bucket/build/vettid-agent-launcher.exe" --only-show-errors
aws s3 cp "$here/runner.ps1" "s3://$bucket/kit/runner.ps1" --only-show-errors

# Every value in the command is a checked name, region or hash: no quoting
# beyond JSON's is needed.
[[ $region =~ ^[a-z0-9-]+$ && $bucket =~ ^[a-z0-9.-]+$ ]] || { echo "run.sh: unexpected region or bucket name" >&2; exit 1; }
script="Read-S3Object -BucketName $bucket -Key kit/runner.ps1 -File C:\\\\vtlab\\\\runner.ps1 -Region $region | Out-Null; & C:\\\\vtlab\\\\runner.ps1 -Bucket $bucket -Region $region -Stack $stack -AgentSha256 $asha -LauncherSha256 $lsha; exit \$LASTEXITCODE"
params=$(printf '{"commands":["%s"],"executionTimeout":["7200"]}' "$script")
cmd=$(aws ssm send-command --instance-ids "$member" --document-name AWS-RunPowerShellScript \
  --parameters "$params" --timeout-seconds 600 --comment "vettid domain-member test $stack" \
  --query Command.CommandId --output text)
echo "runner started as Run Command $cmd (the only one this run sends); it takes 30 to 60 minutes"
while :; do
  sleep 60
  st=$(aws ssm get-command-invocation --command-id "$cmd" --instance-id "$member" --query Status --output text)
  echo "runner: $st"
  case $st in Pending|InProgress|Delayed) ;; *) break ;; esac
done

if aws s3api head-object --bucket "$bucket" --key results/hash-mismatch >/dev/null 2>&1; then
  echo "run.sh: the machine read a build other than the hashes given; nothing was run" >&2
  exit 1
fi
stamp=$(aws s3 cp "s3://$bucket/results/latest" -)
[[ $stamp =~ ^[0-9]{8}T[0-9]{6}$ ]] || { echo "run.sh: no results (status $st)" >&2; exit 1; }
dest="$here/results/$stamp"
aws s3 cp "s3://$bucket/results/$stamp/" "$dest" --recursive --only-show-errors
echo "results: $dest (results.csv: every case with its text and what was left; tokens.json: case 23)"
python3 - "$dest/results.csv" <<'EOF' || cat "$dest/results.csv"
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], encoding='utf-8-sig')))
cols = ['case', 'member', 'expected', 'result', 'matches', 'exit']
w = {c: max(len(c), *(len(str(r.get(c, ''))[:40]) for r in rows)) for c in cols}
print('  '.join(c.ljust(w[c]) for c in cols))
for r in rows:
    print('  '.join(str(r.get(c, ''))[:40].ljust(w[c]) for c in cols))
print('cases not as expected:', sum(1 for r in rows if r.get('matches') == 'NO'))
EOF
