#!/usr/bin/env bash
# Fire each risky API call the remediation Lambda handles and time how long the fix takes.
# Usage: scripts/simulate.sh {s3|sg|trail|iam|cleanup}   (lab account only)
set -euo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-2}}"  # terraform default region
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
BUCKET="remediation-test-$ACCOUNT"
SG_NAME="remediation-test-sg"
TRAIL="${TRAIL:-auto-remediation}"
IAM_USER="remediation-test-user"
TIMEOUT=180

# wait_for <label> <command...>: poll the command every 2s until it succeeds, print elapsed seconds.
wait_for() {
  local label=$1; shift
  until "$@"; do
    if (( SECONDS >= TIMEOUT )); then
      echo "FAIL $label: not remediated after ${TIMEOUT}s (tagged auto-remediate=off? check the Lambda logs)" >&2
      exit 1
    fi
    sleep 2
  done
  echo "OK   $label: remediated in ${SECONDS}s"
}

default_vpc() {
  aws ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text
}

sg_id() {
  aws ec2 describe-security-groups \
    --filters Name=group-name,Values="$SG_NAME" Name=vpc-id,Values="$(default_vpc)" \
    --query 'SecurityGroups[0].GroupId' --output text
}

s3_block_restored() {
  aws s3api get-public-access-block --bucket "$BUCKET" >/dev/null 2>&1
}

sg_closed() {
  [[ $(aws ec2 describe-security-group-rules --filters Name=group-id,Values="$1" \
    --query "length(SecurityGroupRules[?!IsEgress && (CidrIpv4=='0.0.0.0/0' || CidrIpv6=='::/0')])" \
    --output text) == 0 ]]
}

trail_logging() {
  [[ $(aws cloudtrail get-trail-status --name "$TRAIL" --query IsLogging --output text) == True ]]
}

attack_s3() {
  if ! aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    if [[ $REGION == us-east-1 ]]; then
      aws s3api create-bucket --bucket "$BUCKET" >/dev/null
    else
      aws s3api create-bucket --bucket "$BUCKET" \
        --create-bucket-configuration LocationConstraint="$REGION" >/dev/null
    fi
  fi
  aws s3api delete-public-access-block --bucket "$BUCKET"
  SECONDS=0
  echo "attack s3: deleted public access block on $BUCKET"
  wait_for s3 s3_block_restored
}

attack_sg() {
  local id
  id=$(sg_id)
  if [[ $id == None ]]; then
    id=$(aws ec2 create-security-group --group-name "$SG_NAME" --vpc-id "$(default_vpc)" \
      --description "auto-remediation test" --query GroupId --output text)
  fi
  aws ec2 authorize-security-group-ingress --group-id "$id" \
    --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
  SECONDS=0
  echo "attack sg: opened 22/tcp to 0.0.0.0/0 on $id"
  wait_for sg sg_closed "$id"
}

attack_trail() {
  aws cloudtrail stop-logging --name "$TRAIL"
  SECONDS=0
  echo "attack trail: stopped logging on $TRAIL"
  wait_for trail trail_logging
}

# No auto-fix for this one; it exists to fire the Wazuh CreateAccessKey rule.
attack_iam() {
  aws iam create-user --user-name "$IAM_USER" >/dev/null
  local key
  key=$(aws iam create-access-key --user-name "$IAM_USER" --query AccessKey.AccessKeyId --output text)
  echo "attack iam: created $IAM_USER with key $key"
  aws iam delete-access-key --user-name "$IAM_USER" --access-key-id "$key"
  aws iam delete-user --user-name "$IAM_USER"
  echo "OK   iam: deleted key and user"
}

cleanup() {
  if aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    aws s3api delete-bucket --bucket "$BUCKET" && echo "deleted bucket $BUCKET"
  fi
  local id
  id=$(sg_id)
  if [[ $id != None ]]; then
    aws ec2 delete-security-group --group-id "$id" && echo "deleted security group $id"
  fi
}

case "${1:-}" in
  s3)      attack_s3 ;;
  sg)      attack_sg ;;
  trail)   attack_trail ;;
  iam)     attack_iam ;;
  cleanup) cleanup ;;
  *) echo "usage: $0 {s3|sg|trail|iam|cleanup}" >&2; exit 2 ;;
esac
