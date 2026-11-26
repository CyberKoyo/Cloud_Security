"""Auto-remediate risky AWS changes and alert on threats.

Triggered by EventBridge rules (see terraform/main.tf):
  - S3 bucket made public                          -> re-apply Block Public Access
  - Security group opened to world on admin ports  -> revoke those rules
  - CloudTrail logging stopped                     -> restart it
  - Root console sign-in, GuardDuty finding        -> alert only
Every decision is printed as one JSON line, which Wazuh pulls from CloudWatch Logs.
Tag a bucket or security group `auto-remediate=off` to exempt it.
"""
import json
import os
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

ADMIN_PORTS = {int(p) for p in os.environ.get("ADMIN_PORTS", "22,3389").split(",")}
WORLD = {"0.0.0.0/0", "::/0"}

s3 = boto3.client("s3")
ec2 = boto3.client("ec2")
sns = boto3.client("sns")
cloudtrail = boto3.client("cloudtrail")


def _walk(obj, key):
    """Yield every value stored under `key` anywhere in nested dicts/lists."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                yield v
            yield from _walk(v, key)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item, key)


def _exempt(tags):
    return any(t.get("Key") == "auto-remediate" and t.get("Value") == "off" for t in tags or [])


def is_risky(rule):
    """True for an ingress rule open to the internet on all traffic or an admin port."""
    if rule.get("IsEgress"):
        return False
    if rule.get("CidrIpv4") not in WORLD and rule.get("CidrIpv6") not in WORLD:
        return False
    if rule.get("IpProtocol") == "-1":
        return True
    lo, hi = rule.get("FromPort", -1), rule.get("ToPort", -1)
    return any(lo <= port <= hi for port in ADMIN_PORTS)


def remediate_s3(detail):
    bucket = detail["requestParameters"]["bucketName"]
    try:
        tags = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    except ClientError:
        tags = []  # no tags (or can't read them): fail secure and remediate
    if _exempt(tags):
        return {"action": "skipped", "reason": "bucket tagged auto-remediate=off", "resource": bucket}
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return {"action": "remediated", "reason": "re-enabled S3 Block Public Access", "resource": bucket}


def remediate_sg(detail):
    group_id = next(_walk(detail, "groupId"), None) or next(_walk(detail, "GroupId"), None)
    if not group_id:
        return {"action": "alert-only", "reason": "could not find security group id in event"}
    groups = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    if groups and _exempt(groups[0].get("Tags")):
        return {"action": "skipped", "reason": "group tagged auto-remediate=off", "resource": group_id}
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )
    risky = [r for page in pages for r in page["SecurityGroupRules"] if is_risky(r)]
    if not risky:
        return {"action": "none", "reason": "no world-open admin rules", "resource": group_id}
    ec2.revoke_security_group_ingress(
        GroupId=group_id, SecurityGroupRuleIds=[r["SecurityGroupRuleId"] for r in risky]
    )
    return {
        "action": "remediated",
        "reason": "revoked world-open ingress",
        "resource": group_id,
        "revoked": [f'{r["IpProtocol"]}:{r.get("FromPort")}-{r.get("ToPort")} {r.get("CidrIpv4") or r.get("CidrIpv6")}'
                    for r in risky],
    }


def remediate_trail(detail):
    trail = detail["requestParameters"]["name"]
    cloudtrail.start_logging(Name=trail)
    return {"action": "remediated", "reason": "restarted stopped CloudTrail logging", "resource": trail}


def on_guardduty(detail):
    return {
        "action": "alert-only",
        "reason": detail.get("title", "GuardDuty finding"),
        "finding_type": detail.get("type"),
        "severity": detail.get("severity"),
        "resource": detail.get("resource", {}).get("resourceType"),
        "remote_ips": sorted(set(_walk(detail.get("service", {}), "ipAddressV4"))),
    }


def _latency(event):
    try:
        sent = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
        return round((datetime.now(timezone.utc) - sent).total_seconds(), 2)
    except (KeyError, ValueError):
        return None


def handler(event, context):
    detail = event.get("detail", {})
    source = event.get("source")
    name = detail.get("eventName")

    if source == "aws.guardduty":
        result = on_guardduty(detail)
    elif name == "ConsoleLogin":
        result = {"action": "alert-only", "reason": "root user console sign-in",
                  "resource": detail.get("sourceIPAddress")}
    elif source == "aws.s3":
        result = remediate_s3(detail)
    elif source == "aws.ec2":
        result = remediate_sg(detail)
    elif source == "aws.cloudtrail":
        result = remediate_trail(detail)
    else:
        result = {"action": "ignored", "reason": f"unhandled event {source}/{name}"}

    result.update({
        "integration": "auto-remediation",  # stable field for the Wazuh rules to key on
        "event_name": name or event.get("detail-type"),
        "actor": detail.get("userIdentity", {}).get("arn"),
        "source_ip": detail.get("sourceIPAddress"),
        "region": event.get("region"),
        "latency_s": _latency(event),  # event time -> action done; query it in Logs Insights
    })
    print(json.dumps(result, default=str))

    if result["action"] not in ("ignored", "none"):
        sns.publish(
            TopicArn=os.environ["TOPIC_ARN"],
            Subject=f'[{result["action"]}] {result["reason"]}'[:100],
            Message=json.dumps(result, indent=2, default=str),
        )
    return result
