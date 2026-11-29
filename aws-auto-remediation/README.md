# AWS Auto-Remediation Lab

Risky changes in an AWS account (a public S3 bucket, SSH open to the internet, CloudTrail switched off) are detected from CloudTrail through EventBridge and fixed by a Lambda in seconds, with an email alert for each one. Changes to the account-wide guardrails added in Phase 6 (S3 and VPC Block Public Access, EBS snapshot sharing) are alerted, not reverted. GuardDuty findings are alerted and, from Phase 7, enriched with IOC-Inquest threat-intel verdicts. Everything is Terraform, and the account is scored against the AWS FSBP and CIS benchmarks in Security Hub.

## Architecture

```mermaid
flowchart LR
  API["Risky API call<br/>(public bucket, open SG,<br/>StopLogging, root login)"] --> CT[CloudTrail]
  CT --> EB[EventBridge rules]
  GD[GuardDuty] --> EB
  EB --> L["Lambda<br/>handler.py"]
  L -->|boto3 fix| RES[("S3 / Security Group / Trail")]
  L -->|enrich remote IPs| IOC[IOC-Inquest layer]
  L --> SNS[SNS email alert]
  L --> CWL[CloudWatch Logs]
  CT --> BKT[(Logs bucket)]
  CFG[AWS Config] --> BKT
  CFG --> SH[Security Hub score]
  BKT -->|aws-s3 module, ~5 min| W[Wazuh on Proxmox]
  CWL -->|cloudwatchlogs| W
```

## Results

### Time to fix (Phase 5)

Each attack was run about 10 times with `scripts/simulate.sh`. **Lambda** is event time to fix done (`latency_s`, from CloudWatch Logs Insights). **Script** is the attacker's API call to the fix being visible, polled every 2 seconds.

| Attack | Event | Lambda p50 | Lambda worst | Script p50 | Fixed |
|---|---|---|---|---|---|
| S3 bucket made public | `DeleteBucketPublicAccessBlock` | 7.3s | 10.4s | 11s | 10/10 |
| SSH opened to the internet | `AuthorizeSecurityGroupIngress` | 3.6s | 5.2s | 5s | 10/10 |
| CloudTrail logging stopped | `StopLogging` | 3.7s | 7.2s | 4s | 9/10 |

**The missed `StopLogging`.** CloudTrail recorded all 10 calls, but EventBridge matched only 9 (rule metrics: MatchedEvents 9, Invocations 9), so logging stayed off until it was restarted by hand. CloudTrail delivers events to EventBridge on a best-effort basis, and this call came seconds after the previous run's restart. Event-driven remediation is fast but not guaranteed. A real deployment needs a periodic backstop: the `CLOUD_TRAIL_ENABLED` Config rule here, or a scheduled `IsLogging` check.

Also verified:
- **Exemption:** a bucket tagged `auto-remediate=off` was skipped and alerted, not changed.
- **GuardDuty:** a Medium sample finding (`Recon:EC2/Portscan`, severity 5) alerted in 1.4s. A Low sample (`Recon:EC2/PortProbeUnprotectedPort`) was dropped by the severity >= 4 filter, as designed.
- **Root sign-in:** the Lambda path works with a synthetic event. See known gaps for why there's no live test.

### Security Hub score (Phases 3 and 6)

| Standard | Baseline | After hardening |
|---|---|---|
| AWS Foundational Security Best Practices | 91% (314 passed, 31 failed) | 97% (334 passed, 12 failed) |
| CIS AWS Foundations Benchmark v3.0.0 | 58% (21 passed, 15 failed) | 78% (28 passed, 8 failed) |
| Overall (each control counted once across both standards) | 89% (321 passed, 38 failed) | 95% (342 passed, 18 failed) |

### Hardening checks (Phase 6)

- **Prevention, not just repair.** `scripts/simulate.sh policy` tags the test bucket `auto-remediate=off` so the Lambda skips it, removes the bucket's own block, then tries an anonymous-read bucket policy. The account-level block refused it: `public policies are prevented by the BlockPublicPolicy setting in S3 Block Public Access`. Before Phase 6 the same call would have made the bucket public for the seconds until the Lambda reacted.
- **A first attempt that proved nothing.** The policy call was first added inside the `s3` attack, which leaves the Lambda active. CloudTrail showed the Lambda restoring the bucket block at 07:02:05 and the policy being refused at 07:02:10, so the bucket's own block could have been what refused it. The exempt-bucket version takes the Lambda out of the race.
- **Guardrail alerts.** All four events in the `guard-changed` rule raised `alert-only`. Event to alert: `ModifyVpcBlockPublicAccessOptions` 1.8s, `DisableSnapshotBlockPublicAccess` 2.8s, `DeleteAccountPublicAccessBlock` 6.5s, `PutAccountPublicAccessBlock` 6.9s. The VPC block was re-saved unchanged. The S3 account block and snapshot block were turned off and restored within seconds, with no snapshots in the account and both buckets keeping their own blocks, so nothing was exposed. `terraform plan` showed no drift afterwards.

## Accepted findings

| Control | Why accepted | What compensates |
|---|---|---|
| IAM.6: hardware MFA for root | Root credentials are managed by the organization; no hardware key in a lab | Root is not used; root sign-in is detected (Wazuh rule 100204) |
| CloudTrail.2: KMS encryption on the trail | About $1/month for a customer-managed key in a lab | SSE-S3 encryption, TLS-only bucket policy, log file validation, 30-day expiry |
| EC2.10, EC2.55, EC2.56, EC2.57, EC2.58, EC2.60: VPC interface endpoints | About $7/month each, roughly $45/month for six, and no workloads run in the VPC | VPC Block Public Access blocks internet gateway traffic (EC2.172); flow logs on (EC2.6) |
| Macie.1: Macie enabled | Charged per bucket and GB scanned; the only bucket holds logs, not sensitive data | Logs bucket is private, TLS-only and expires objects after 30 days |
| S3.9: server access logging on the logs bucket | Would need another bucket just to log access to the log bucket | CloudTrail records bucket-level API calls; Wazuh reads them |

The CIS standard first came up `INCOMPLETE` (`NO_AVAILABLE_CONFIGURATION_RECORDER`): Terraform enabled it in parallel with the Config recorder. Fixed by making both standards subscriptions depend on the recorder status, then re-enabling CIS.

## Known gaps

- **No live root-login alert.** An organization SCP restricts this account to us-east-2, and root console sign-ins are recorded in us-east-1, so the us-east-2 EventBridge rule never sees them. The multi-region trail still writes them to the logs bucket, where Wazuh picks them up.
- **Best-effort event delivery** (see the missed `StopLogging` above).
- **Bucket block weakened in place isn't caught.** The S3 rule watches `DeleteBucketPublicAccessBlock`, not `PutBucketPublicAccessBlock` with settings set to false, because the Lambda's own fix is that same call and would trigger itself. The account-level block still holds in that case.
- **Noisy alerts on the logs bucket.** Any `PutBucketPolicy` fires the S3 rule, including Terraform's own updates and AWS adding flow-log delivery rights. The Lambda re-applies a block that was already on and emails "remediated".
- **VPC Block Public Access is bidirectional for the whole region.** Anything later run here with internet access, such as a cloud Wazuh server, needs an exclusion.

## Repo layout

| Path | What |
|---|---|
| `lambda/handler.py` | Remediation and alerting Lambda |
| `tests/test_handler.py` | Unit tests (`uv run pytest -q`) |
| `terraform/` | Logging, detection, remediation, hardening and Wazuh reader resources |
| `scripts/simulate.sh` | Attack simulations: `s3`, `policy`, `sg`, `trail`, `iam`, `cleanup` |
| `scripts/build_layer.sh` | Builds the IOC-Inquest Lambda layer |
| `docs/TUTORIAL.md` | Step-by-step build guide |

## Cost and teardown

About $0–5/month in a quiet account; GuardDuty and Security Hub have 30-day free trials. A $10 budget alarm is part of the Terraform.

```bash
scripts/simulate.sh cleanup
terraform -chdir=terraform destroy
aws ssm delete-parameter --name /auto-remediation/ioc-inquest-keys
```

`force_destroy` is set on the logs bucket so teardown works. That's a lab-only choice.
