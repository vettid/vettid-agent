#!/usr/bin/env bash
# Removes everything the lab made, then lists what is still there:
# machines, disks, network interfaces, endpoints, the VPC, parameters, the
# bucket, schedules, roles and policies. Makes no Run Command.
#
#   down.sh --profile P --account ACCOUNT_ID --stack vtlab-xxxxxx [--region us-east-1]
#
# Exits 0 only when the stack was there, and every check ran and found
# nothing left; 1 when something is left, a check could not be made (a
# login that expired, a wrong profile or region), or there was no such
# stack (a mistyped name?): then it says which, and nothing counts as gone.
set -uo pipefail

region=us-east-1 profile='' stack='' account=''
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$2; shift 2 ;;
    --account) account=$2; shift 2 ;;
    --stack) stack=$2; shift 2 ;;
    --region) region=$2; shift 2 ;;
    *) echo "down.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ $stack =~ ^vtlab-[0-9a-f]{6}$ ]] || { echo "down.sh: --stack is a lab stack name (vtlab-xxxxxx)" >&2; exit 2; }
[ -n "$profile" ] && [ -n "$account" ] || { echo "down.sh: --profile and --account are needed" >&2; exit 2; }
aws() { command aws --profile "$profile" --region "$region" "$@"; }

got=$(aws sts get-caller-identity --query Account --output text 2>&1) ||
  { echo "down.sh: the profile's login does not work ($got); nothing removed or checked" >&2; exit 1; }
[ "$got" = "$account" ] || { echo "down.sh: the profile reaches account $got, not $account; nothing removed or checked" >&2; exit 1; }

failed=() left=()
# q VAR WHAT CMD...: runs an AWS query into VAR, in this shell; a failure
# is recorded under WHAT, never read as "nothing there".
q() {
  local __var=$1 what=$2 out; shift 2
  if out=$("$@" 2>&1); then
    printf -v "$__var" '%s' "$out"
  else
    printf -v "$__var" '%s' ''
    failed+=("$what: ${out//$'\n'/ }")
    return 1
  fi
}
# have WHAT CMD...: a query whose output, if any, is something left.
have() {
  local what=$1 v; shift
  q v "$what" "$@" || return 0
  [ -z "$v" ] || [ "$v" = None ] || left+=("$what: $v")
}

# The stack's state into $state: its status, GONE when its own "does not
# exist" error says so, or UNKNOWN (recorded as a check not made).
stack_state() {
  local out
  if out=$(aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].StackStatus' --output text 2>&1); then
    state=$out
  elif [[ $out == *"does not exist"* ]]; then
    state=GONE
  else
    state=UNKNOWN
    failed+=("the stack: ${out//$'\n'/ }")
  fi
}

stack_state
was_there=$state
vpc='' bucket=''
if [ "$state" != GONE ] && [ "$state" != UNKNOWN ]; then
  # Names to check afterwards, read while the stack still says them.
  q vpc "the stack's VPC" aws cloudformation describe-stack-resources --stack-name "$stack" \
    --query "StackResources[?LogicalResourceId=='Vpc'].PhysicalResourceId" --output text
  q bucket "the stack's bucket" aws cloudformation describe-stack-resources --stack-name "$stack" \
    --query "StackResources[?LogicalResourceId=='Bucket'].PhysicalResourceId" --output text
fi
[ "$vpc" = None ] && vpc=''
[ "$bucket" = None ] && bucket=''

# The password parameters are not the stack's: removed first.
names=
if q names parameters aws ssm get-parameters-by-path --path "/vtlab/$stack" --recursive --query 'Parameters[].Name' --output text; then
  for n in $names; do
    q _ "deleting $n" aws ssm delete-parameter --name "$n"
  done
fi
if [ -n "$bucket" ]; then
  q _ "emptying the bucket" aws s3 rm "s3://$bucket" --recursive --only-show-errors
fi
if [ "$state" != GONE ] && [ "$state" != UNKNOWN ]; then
  q _ "deleting the stack" aws cloudformation delete-stack --stack-name "$stack" &&
    q _ "waiting for the stack's deletion" aws cloudformation wait stack-delete-complete --stack-name "$stack"
fi

stack_state
[ "$state" = GONE ] || [ "$state" = UNKNOWN ] || left+=("stack: $stack ($state)")
have machines aws ec2 describe-instances --filters "Name=tag:aws:cloudformation:stack-name,Values=$stack" \
  Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down \
  --query 'Reservations[].Instances[].InstanceId' --output text
have disks aws ec2 describe-volumes --filters "Name=tag:vtlab-stack,Values=$stack" --query 'Volumes[].VolumeId' --output text
have interfaces aws ec2 describe-network-interfaces --filters "Name=tag:vtlab-stack,Values=$stack" --query 'NetworkInterfaces[].NetworkInterfaceId' --output text
# The VPC by its tag too, in case the stack's record was gone before.
have "vpc (by its name)" aws ec2 describe-vpcs --filters "Name=tag:Name,Values=$stack" --query 'Vpcs[].VpcId' --output text
if [ -n "$vpc" ]; then
  have vpc aws ec2 describe-vpcs --filters "Name=vpc-id,Values=$vpc" --query 'Vpcs[].VpcId' --output text
  have endpoints aws ec2 describe-vpc-endpoints --filters "Name=vpc-id,Values=$vpc" --query 'VpcEndpoints[].VpcEndpointId' --output text
  have "interfaces in the vpc" aws ec2 describe-network-interfaces --filters "Name=vpc-id,Values=$vpc" --query 'NetworkInterfaces[].NetworkInterfaceId' --output text
fi
have parameters aws ssm get-parameters-by-path --path "/vtlab/$stack" --recursive --query 'Parameters[].Name' --output text
if [ -n "$bucket" ]; then
  # Gone only when S3 says so (404); any other error is a check not made.
  if out=$(aws s3api head-bucket --bucket "$bucket" 2>&1); then
    left+=("bucket: $bucket")
  elif [[ $out != *"404"* && $out != *"Not Found"* ]]; then
    failed+=("the bucket $bucket: ${out//$'\n'/ }")
  fi
fi
have schedules aws scheduler list-schedules --name-prefix "$stack" --query 'Schedules[].Name' --output text
have roles aws iam list-roles --query "Roles[?starts_with(RoleName, '$stack')].RoleName" --output text
have policies aws iam list-policies --scope Local --query "Policies[?starts_with(PolicyName, '$stack')].PolicyName" --output text

status=0
if [ ${#failed[@]} -gt 0 ]; then
  echo "NOT CHECKED (run down.sh again once these work):"; printf '  %s\n' "${failed[@]}"; status=1
fi
if [ ${#left[@]} -gt 0 ]; then
  echo "LEFT:"; printf '  %s\n' "${left[@]}"; status=1
fi
if [ $status = 0 ] && [ "$was_there" = GONE ]; then
  # Nothing to remove under this name: a lab removed before, or a
  # mistyped name while the real lab is still there.
  echo "no stack named $stack was found, and nothing of it is left; if a lab should be up, check the name"
  status=1
fi
[ $status = 0 ] && echo "stack $stack and everything it made are gone"
exit $status
