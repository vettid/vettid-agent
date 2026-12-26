#!/usr/bin/env bash
# Removes everything the lab made, then lists what is still there:
# machines, disks, network interfaces, endpoints, the VPC, parameters, the
# bucket, schedules, roles and policies. Exits 1 if anything is. Makes no
# Run Command.
#
#   down.sh --profile P --stack vtlab-xxxxxx [--region us-east-1]
set -uo pipefail

region=us-east-1 profile='' stack=''
while [ $# -gt 0 ]; do
  case $1 in
    --profile) profile=$2; shift 2 ;;
    --stack) stack=$2; shift 2 ;;
    --region) region=$2; shift 2 ;;
    *) echo "down.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ $stack =~ ^vtlab-[0-9a-f]{6}$ ]] || { echo "down.sh: --stack is a lab stack name (vtlab-xxxxxx)" >&2; exit 2; }
[ -n "$profile" ] || { echo "down.sh: --profile is needed" >&2; exit 2; }
aws() { command aws --profile "$profile" --region "$region" "$@"; }
res() {
  aws cloudformation describe-stack-resources --stack-name "$stack" \
    --query "StackResources[?LogicalResourceId=='$1'].PhysicalResourceId" --output text 2>/dev/null || true
}

# Names to check afterwards, read while the stack still says them.
vpc=$(res Vpc) bucket=$(res Bucket)

# The password parameters are not the stack's: removed first.
for n in $(aws ssm get-parameters-by-path --path "/vtlab/$stack" --recursive --query 'Parameters[].Name' --output text); do
  aws ssm delete-parameter --name "$n"
done
if [ -n "$bucket" ] && [ "$bucket" != None ]; then
  aws s3 rm "s3://$bucket" --recursive --only-show-errors
fi
aws cloudformation delete-stack --stack-name "$stack"
aws cloudformation wait stack-delete-complete --stack-name "$stack"

left=()
add() { [ -z "$2" ] || [ "$2" = None ] || left+=("$1: $2"); }
st=$(aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].StackStatus' --output text 2>/dev/null) && add stack "$stack ($st)"
add machines "$(aws ec2 describe-instances --filters "Name=tag:aws:cloudformation:stack-name,Values=$stack" \
  Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down \
  --query 'Reservations[].Instances[].InstanceId' --output text)"
add disks "$(aws ec2 describe-volumes --filters "Name=tag:vtlab-stack,Values=$stack" --query 'Volumes[].VolumeId' --output text)"
add interfaces "$(aws ec2 describe-network-interfaces --filters "Name=tag:vtlab-stack,Values=$stack" --query 'NetworkInterfaces[].NetworkInterfaceId' --output text)"
if [ -n "$vpc" ] && [ "$vpc" != None ]; then
  add vpc "$(aws ec2 describe-vpcs --filters "Name=vpc-id,Values=$vpc" --query 'Vpcs[].VpcId' --output text)"
  add endpoints "$(aws ec2 describe-vpc-endpoints --filters "Name=vpc-id,Values=$vpc" --query 'VpcEndpoints[].VpcEndpointId' --output text)"
  add "interfaces in the vpc" "$(aws ec2 describe-network-interfaces --filters "Name=vpc-id,Values=$vpc" --query 'NetworkInterfaces[].NetworkInterfaceId' --output text)"
fi
add parameters "$(aws ssm get-parameters-by-path --path "/vtlab/$stack" --recursive --query 'Parameters[].Name' --output text)"
if [ -n "$bucket" ] && [ "$bucket" != None ] && aws s3api head-bucket --bucket "$bucket" 2>/dev/null; then add bucket "$bucket"; fi
add schedules "$(aws scheduler list-schedules --name-prefix "$stack" --query 'Schedules[].Name' --output text)"
add roles "$(aws iam list-roles --query "Roles[?starts_with(RoleName, '$stack')].RoleName" --output text)"
add policies "$(aws iam list-policies --scope Local --query "Policies[?starts_with(PolicyName, '$stack')].PolicyName" --output text)"

if [ ${#left[@]} -gt 0 ]; then
  echo "LEFT:"; printf '  %s\n' "${left[@]}"; exit 1
fi
echo "stack $stack and everything it made are gone"
