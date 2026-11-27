# AWS Auto-Remediation Lab

Risky changes in an AWS account (a public S3 bucket, SSH open to the internet, CloudTrail switched off) are detected from CloudTrail through EventBridge and fixed by a Lambda in seconds, with an email alert for each one. GuardDuty findings are alerted and, from Phase 7, enriched with IOC-Inquest threat-intel verdicts. Everything is Terraform, and the account is scored against the AWS FSBP and CIS benchmarks in Security Hub.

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
| AWS Foundational Security Best Practices | _TBD_ | _TBD_ |
| CIS AWS Foundations Benchmark v3.0.0 | _TBD_ | _TBD_ |

## Accepted findings

| Control | Why accepted | What compensates |
|---|---|---|
| IAM.6: hardware MFA for root | Root credentials are managed by the organization; no hardware key in a lab | Root is not used; root sign-in is detected (Wazuh rule 100204) |
| CloudTrail.2: KMS encryption on the trail | About $1/month for a customer-managed key in a lab | SSE-S3 encryption, TLS-only bucket policy, log file validation, 30-day expiry |

## Known gaps

- **No live root-login alert.** An organization SCP restricts this account to us-east-2, and root console sign-ins are recorded in us-east-1, so the us-east-2 EventBridge rule never sees them. The multi-region trail still writes them to the logs bucket, where Wazuh picks them up.
- **Best-effort event delivery** (see the missed `StopLogging` above).

## Repo layout

| Path | What |
|---|---|
| `lambda/handler.py` | Remediation and alerting Lambda |
| `tests/test_handler.py` | Unit tests (`uv run pytest -q`) |
| `terraform/` | Logging, detection, remediation, hardening and Wazuh reader resources |
| `scripts/simulate.sh` | Attack simulations: `s3`, `sg`, `trail`, `iam`, `cleanup` |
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
