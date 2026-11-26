import os
import sys
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ["TOPIC_ARN"] = "arn:aws:sns:us-east-1:111122223333:test"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))
import handler  # noqa: E402


@pytest.fixture(autouse=True)
def fake_clients(monkeypatch):
    for name in ("s3", "ec2", "sns", "cloudtrail"):
        monkeypatch.setattr(handler, name, MagicMock())


def ct_event(source, name, params, **detail):
    return {
        "source": source,
        "detail-type": "AWS API Call via CloudTrail",
        "time": "2026-11-24T18:00:00Z",
        "region": "us-east-1",
        "detail": {"eventName": name, "requestParameters": params,
                   "userIdentity": {"arn": "arn:aws:iam::111122223333:user/attacker"}, **detail},
    }


def rule(rid, cidr="0.0.0.0/0", proto="tcp", lo=22, hi=22, egress=False, v6=False):
    r = {"SecurityGroupRuleId": rid, "IpProtocol": proto, "FromPort": lo, "ToPort": hi, "IsEgress": egress}
    r["CidrIpv6" if v6 else "CidrIpv4"] = cidr
    return r


@pytest.mark.parametrize("r, expected", [
    (rule("a"), True),                                  # SSH from anywhere
    (rule("b", lo=443, hi=443), False),                 # HTTPS from anywhere is fine
    (rule("c", proto="-1", lo=-1, hi=-1), True),        # all traffic
    (rule("d", cidr="::/0", lo=3389, hi=3389, v6=True), True),
    (rule("e", cidr="10.0.0.0/8"), False),              # private range
    (rule("f", egress=True), False),
    (rule("g", lo=0, hi=65535), True),                  # range covering 22
    (rule("h", proto="icmp", lo=-1, hi=-1), False),
])
def test_is_risky(r, expected):
    assert handler.is_risky(r) is expected


def test_s3_untagged_bucket_is_locked_and_alerted():
    handler.s3.get_bucket_tagging.side_effect = ClientError({"Error": {"Code": "NoSuchTagSet"}}, "GetBucketTagging")
    out = handler.handler(ct_event("aws.s3", "DeleteBucketPublicAccessBlock", {"bucketName": "b1"}), None)
    assert out["action"] == "remediated"
    cfg = handler.s3.put_public_access_block.call_args.kwargs["PublicAccessBlockConfiguration"]
    assert all(cfg.values()) and len(cfg) == 4
    handler.sns.publish.assert_called_once()


def test_s3_exempt_bucket_untouched():
    handler.s3.get_bucket_tagging.return_value = {"TagSet": [{"Key": "auto-remediate", "Value": "off"}]}
    out = handler.handler(ct_event("aws.s3", "PutBucketPolicy", {"bucketName": "site"}), None)
    assert out["action"] == "skipped"
    handler.s3.put_public_access_block.assert_not_called()


def test_sg_revokes_only_risky_rules():
    handler.ec2.describe_security_groups.return_value = {"SecurityGroups": [{"Tags": []}]}
    handler.ec2.get_paginator.return_value.paginate.return_value = [
        {"SecurityGroupRules": [rule("sgr-ssh"), rule("sgr-web", lo=443, hi=443)]}
    ]
    out = handler.handler(ct_event("aws.ec2", "AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}), None)
    assert out["action"] == "remediated"
    handler.ec2.revoke_security_group_ingress.assert_called_once_with(GroupId="sg-1", SecurityGroupRuleIds=["sgr-ssh"])


def test_sg_nothing_risky_no_alert():
    handler.ec2.describe_security_groups.return_value = {"SecurityGroups": [{"Tags": []}]}
    handler.ec2.get_paginator.return_value.paginate.return_value = [{"SecurityGroupRules": [rule("w", lo=80, hi=80)]}]
    out = handler.handler(ct_event("aws.ec2", "AuthorizeSecurityGroupIngress", {"groupId": "sg-1"}), None)
    assert out["action"] == "none"
    handler.sns.publish.assert_not_called()


def test_sg_id_found_in_modify_rules_request():
    handler.ec2.describe_security_groups.return_value = {"SecurityGroups": [{}]}
    handler.ec2.get_paginator.return_value.paginate.return_value = [{"SecurityGroupRules": []}]
    params = {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-9"}}
    out = handler.handler(ct_event("aws.ec2", "ModifySecurityGroupRules", params), None)
    assert out["resource"] == "sg-9"


def test_stopped_trail_restarted():
    out = handler.handler(ct_event("aws.cloudtrail", "StopLogging", {"name": "auto-remediation"}), None)
    assert out["action"] == "remediated"
    handler.cloudtrail.start_logging.assert_called_once_with(Name="auto-remediation")


def test_guardduty_collects_remote_ips():
    event = {
        "source": "aws.guardduty", "detail-type": "GuardDuty Finding", "time": "2026-11-24T18:00:00Z",
        "detail": {"type": "Recon:EC2/PortProbeUnprotectedPort", "severity": 5, "title": "Port probe",
                   "service": {"action": {"portProbeAction": {"portProbeDetails": [
                       {"remoteIpDetails": {"ipAddressV4": "198.51.100.7"}},
                       {"remoteIpDetails": {"ipAddressV4": "198.51.100.7"}},
                       {"remoteIpDetails": {"ipAddressV4": "203.0.113.9"}}]}}}},
    }
    out = handler.handler(event, None)
    assert out["remote_ips"] == ["198.51.100.7", "203.0.113.9"]
    assert out["integration"] == "auto-remediation"
    handler.sns.publish.assert_called_once()


def test_unknown_event_ignored_quietly():
    out = handler.handler({"source": "aws.foo", "detail": {}}, None)
    assert out["action"] == "ignored" and out["latency_s"] is None
    handler.sns.publish.assert_not_called()
