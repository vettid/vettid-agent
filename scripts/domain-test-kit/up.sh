#!/usr/bin/env bash
# Makes the domain-member test lab (README.md): checks the account has
# room, deploys stack.yaml, and puts the machines' scripts in its bucket.
# The machines end by themselves after --hours (24; 1 to 48). Makes no
# Run Command.
#
#   up.sh --profile P --account ACCOUNT_ID [--region us-east-1] [--hours 24]
#         [--margin-vcpus 8]
#
# --account must be the account the profile reaches, or nothing is made.
# The stack's name is printed before anything is made: down.sh needs it.
# Needs bash, the AWS CLI v2 and GNU date.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
region=us-east-1 hours=24 profile='' account='' margin=8
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$2; shift 2 ;;
    --account) account=$2; shift 2 ;;
    --region) region=$2; shift 2 ;;
    --hours) hours=$2; shift 2 ;;
    --margin-vcpus) margin=$2; shift 2 ;;
    *) echo "up.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$profile" ] && [ -n "$account" ] || { echo "usage: up.sh --profile P --account ACCOUNT_ID [--region R] [--hours H] [--margin-vcpus N]" >&2; exit 2; }
case $hours in ''|*[!0-9]*) echo "up.sh: --hours is a whole number from 1 to 48" >&2; exit 2 ;; esac
[ "$hours" -ge 1 ] && [ "$hours" -le 48 ] || { echo "up.sh: --hours is a whole number from 1 to 48" >&2; exit 2; }
case $margin in ''|*[!0-9]*) echo "up.sh: --margin-vcpus is a whole number" >&2; exit 2 ;; esac
aws() { command aws --profile "$profile" --region "$region" "$@"; }

got=$(aws sts get-caller-identity --query Account --output text) || { echo "up.sh: the profile's login does not work (expired?); nothing made" >&2; exit 1; }
[ "$got" = "$account" ] || { echo "up.sh: the profile reaches account $got, not $account; nothing made" >&2; exit 1; }
arn=$(aws sts get-caller-identity --query Arn --output text)
# An assumed role's session ARN gives the role's name; its IAM ARN, path
# included (an Identity Center role's is /aws-reserved/sso.amazonaws.com/),
# is read from IAM, for the bucket policy's PrincipalArn.
if [[ $arn =~ ^arn:aws:sts::[0-9]+:assumed-role/([^/]+)/ ]]; then
  arn=$(aws iam get-role --role-name "${BASH_REMATCH[1]}" --query Role.Arn --output text) ||
    { echo "up.sh: the role ${BASH_REMATCH[1]} could not be read from IAM; nothing made" >&2; exit 1; }
fi
[[ $arn =~ ^arn:aws:iam::$account:(role|user)/ ]] || { echo "up.sh: $arn is not a role or user of $account; nothing made" >&2; exit 1; }

# Room: one more VPC, and 4 more running on-demand standard vCPUs plus a
# margin (a staging host replaced during the lab's day needs room too).
fits() { awk -v used="$1" -v more="$2" -v quota="$3" 'BEGIN { exit !(used + more <= quota) }'; }
vpcs=$(aws ec2 describe-vpcs --query 'length(Vpcs)' --output text)
vpcq=$(aws service-quotas get-service-quota --service-code vpc --quota-code L-F678F1CE --query Quota.Value --output text)
fits "$vpcs" 1 "$vpcq" || { echo "up.sh: $vpcs VPCs of a quota of $vpcq in $region; no room for one more" >&2; exit 1; }
vcpus=$(aws ec2 describe-instances --filters Name=instance-state-name,Values=pending,running \
  --query 'Reservations[].Instances[].[CpuOptions.CoreCount, CpuOptions.ThreadsPerCore]' --output text |
  awk '{ n += $1 * $2 } END { print n + 0 }')
cpuq=$(aws service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A --query Quota.Value --output text)
fits "$vcpus" $((4 + margin)) "$cpuq" || { echo "up.sh: $vcpus on-demand vCPUs running of a quota of $cpuq; no room for 4 more and a margin of $margin" >&2; exit 1; }
echo "room: $vpcs of $vpcq VPCs, $vcpus of $cpuq vCPUs in use"

stack=vtlab-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')
end=$(date -u -d "+$hours hours" +%Y-%m-%dT%H:%M:%S)
echo "stack: $stack (to remove it: down.sh --profile $profile --account $account --stack $stack)"
if ! aws cloudformation deploy --stack-name "$stack" --template-file "$here/stack.yaml" \
  --capabilities CAPABILITY_IAM --tags purpose=vettid-domain-test \
  --parameter-overrides "EndAt=$end" "OperatorArn=$arn"; then
  echo "up.sh: the stack failed; remove what was made with: down.sh --profile $profile --account $account --stack $stack" >&2
  exit 1
fi
bucket=$(aws cloudformation describe-stacks --stack-name "$stack" \
  --query "Stacks[0].Outputs[?OutputKey=='Bucket'].OutputValue" --output text)
for f in dc.ps1 member.ps1 runner.ps1; do
  aws s3 cp "$here/$f" "s3://$bucket/kit/$f" --only-show-errors ||
    { echo "up.sh: copying $f failed; the machines wait for it. Remove the lab with: down.sh --profile $profile --account $account --stack $stack" >&2; exit 1; }
done
echo "stack $stack is up; its machines end at $end UTC"
echo "the domain takes about 20 minutes; then run.sh --profile $profile --account $account --stack $stack ..."
echo "after the machines end, the three endpoints go on costing about \$0.72 a day until down.sh removes them"
