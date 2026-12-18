# AWS Auto-Remediation Lab

[![CI](https://github.com/CyberKoyo/Cloud_Security/actions/workflows/ci.yml/badge.svg)](https://github.com/CyberKoyo/Cloud_Security/actions/workflows/ci.yml)

Risky changes in an AWS account (a public S3 bucket, SSH open to the internet, CloudTrail switched off) are detected from CloudTrail through EventBridge and fixed by a Lambda in seconds, with an email alert for each one. Changes to the account-wide guardrails added in Phase 6 (S3 and VPC Block Public Access, EBS snapshot sharing) are alerted, not reverted. GuardDuty findings are alerted and, from Phase 7, enriched with IOC-Inquest threat-intel verdicts. Everything is Terraform, and the account is scored against the AWS FSBP and CIS benchmarks in Security Hub.

![SSH opened to the internet and closed again by the Lambda in 5 seconds](docs/img/remediation-sg.gif)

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

![Alert email sent after a remediation](docs/img/alert-email.png)

### Security Hub score (Phases 3 and 6)

| Standard | Baseline | After hardening |
|---|---|---|
| AWS Foundational Security Best Practices | 91% (314 passed, 31 failed) | 97% (334 passed, 12 failed) |
| CIS AWS Foundations Benchmark v3.0.0 | 58% (21 passed, 15 failed) | 78% (28 passed, 8 failed) |
| Overall (each control counted once across both standards) | 89% (321 passed, 38 failed) | 95% (342 passed, 18 failed) |

<p><img src="docs/img/security-hub-baseline.png" width="49%" alt="Security Hub scores at baseline"> <img src="docs/img/security-hub-hardened.png" width="49%" alt="Security Hub scores after hardening"></p>

### Hardening checks (Phase 6)

- **Prevention, not just repair.** `scripts/simulate.sh policy` tags the test bucket `auto-remediate=off` so the Lambda skips it, removes the bucket's own block, then tries an anonymous-read bucket policy. The account-level block refused it: `public policies are prevented by the BlockPublicPolicy setting in S3 Block Public Access`. Before Phase 6 the same call would have made the bucket public for the seconds until the Lambda reacted.
- **A first attempt that proved nothing.** The policy call was first added inside the `s3` attack, which leaves the Lambda active. CloudTrail showed the Lambda restoring the bucket block at 07:02:05 and the policy being refused at 07:02:10, so the bucket's own block could have been what refused it. The exempt-bucket version takes the Lambda out of the race.
- **Guardrail alerts.** All four events in the `guard-changed` rule raised `alert-only`. Event to alert: `ModifyVpcBlockPublicAccessOptions` 1.8s, `DisableSnapshotBlockPublicAccess` 2.8s, `DeleteAccountPublicAccessBlock` 6.5s, `PutAccountPublicAccessBlock` 6.9s. The VPC block was re-saved unchanged. The S3 account block and snapshot block were turned off and restored within seconds, with no snapshots in the account and both buckets keeping their own blocks, so nothing was exposed. `terraform plan` showed no drift afterwards.

### Threat intel (Phase 7)

Each public remote IP in a GuardDuty finding (up to 5) is looked up with IOC-Inquest, run from a Lambda layer with its API keys in an SSM SecureString. The alert carries the verdict, the reasons for it (`signals`), the lookup time (`lookup_s`) and any source that failed (`source_errors`).

Tested by invoking the Lambda with a finding for `3.130.168.2` (AbuseIPDB: 100% confidence, 11,577 reports), with the event stamped at the time of the call:

```json
"3.130.168.2": {"level": "MALICIOUS", "score": 60,
  "signals": ["this IP has 100% AbuseIPDB confidence across 11577 reports",
              "OTX pulses reference this indicator (50 recorded instances)"],
  "lookup_s": 8.75}
```

![GuardDuty alert enriched with an IOC-Inquest MALICIOUS verdict](docs/img/ioc-inquest-alert.png)

The alert went out 17.6s after the event time; 8.75s of that was the IOC-Inquest lookup. The Lambda was invoked directly, so this leaves out EventBridge delivery, which took about 1.4s for a sample finding.

| Run | Total | IOC-Inquest lookup |
|---|---|---|
| Cold start, layer without `.pyc` | 12.5s | 6.2s |
| Cold start, layer with `.pyc` | 8.0s | 5.0s |
| Warm (IOC-Inquest cache in `/tmp`) | 0.29s | 0.18s |
| crt.sh not answering | | 20.4s |

What the first live tests found:
- **Every IP came back UNKNOWN.** The first run scored an IP with 100% AbuseIPDB confidence UNKNOWN (20). IOC-Inquest returned UNKNOWN whenever VirusTotal had no record, and it only asks VirusTotal about file hashes, so no IP could ever get a verdict. Fixed in IOC-Inquest: an IP lookup is now judged on IP sources, and the looked-up IP at 75% or more AbuseIPDB confidence is MALICIOUS on its own. The same fix reads AbuseIPDB's `totalReports`; the report count had always been 0.
- **6 seconds of every cold start was bytecode compilation.** The layer shipped `.py` files only, and `/opt` is read-only, so each cold start recompiled all 679 modules. `scripts/build_layer.sh` now ships `.pyc` for Python 3.12.
- **Censys was failing silently.** `source_errors` showed `Censys API Error 401` on every lookup. The key was replaced.
- **Timeout raised from 60s to 120s.** Lookups run one after another, so a finding with 5 IPs at about 20s each would have hit 60s, and a timeout loses the alert.

### Wazuh detection (Phase 8)

Wazuh on Proxmox (lab build: [SIEM-Simulation](https://github.com/CyberKoyo/SIEM-Simulation)) reads CloudTrail from the logs bucket and the Lambda's log group every 5 minutes. The custom rules in `wazuh/local_rules.xml` were tested with `scripts/simulate.sh trail|s3|sg|iam`, failed console sign-ins by a throwaway IAM user, and two GuardDuty test events sent to the Lambda. **Latency** is the Wazuh alert time minus the CloudTrail `eventTime`.

![Wazuh dashboard with cloud alerts, pfSense denies and Sysmon detections](docs/img/hybrid-siem.png)

![Wazuh timeline: CloudTrail StopLogging detected (100202), then the Lambda's fix (100210)](docs/img/wazuh-pipeline.png)

| Rule | Detects | Fired | Latency |
|---|---|---|---|
| 100201 | Security group opened to the internet | yes | 190s |
| 100205 | Failed console sign-in | 5 | 245–254s |
| 100200 | S3 bucket exposed | yes | 253s |
| 100206 | Console brute force (5 failures from one IP in 5 min) | yes | 258s |
| 100202 | CloudTrail logging stopped | yes | 312s |
| 100203 | New access key | yes | 456s |
| 100210 | Auto-remediation confirmed (Lambda log) | 3 | about 10s after its CloudTrail alert |
| 100211 | GuardDuty finding (Lambda log) | yes | — |
| 100212 | GuardDuty finding from an IP rated MALICIOUS | yes | — |
| 100204 | Root console sign-in | not tested | — |

- **About 4 minutes to detect, against seconds to fix.** CloudTrail alerts took a median of 252s (range 190–456s). In the same run the Lambda fixed `StopLogging` in 8.0s, `DeleteBucketPublicAccessBlock` in 8.3s and `AuthorizeSecurityGroupIngress` in 3.2s. All alerts arrived at a 5-minute poll, so the poll interval plus CloudTrail's S3 delivery make up the latency. The SIEM is for visibility and correlation; the Lambda is the response.
- **Detection and response on one timeline.** Each CloudTrail alert (100200–100202) is followed by the Lambda's 100210 confirmation, which shows both halves working together.
- **100206 fired on the 6th failure, not the 5th.** Wazuh's `frequency="5"` fires on the next match after 5, and CloudTrail files aren't in time order, so the alert landed on the earliest of the 6 sign-in events.
- **100212 replaces 100211.** 100212 is a child of 100211, so a MALICIOUS finding raises only 100212. Testing both took two events: one with a documentation-range IP (no verdict) and one with an IP rated MALICIOUS.
- **Rule ID filters overlap.** The pfSense rules sit in the same 1002xx range (100221), so `rule.id: 1002*` was dominated by mDNS blocks. The dashboard filters on `rule.groups: cloud and rule.groups: custom` instead.
- **Root sign-in is untested.** Root is managed by the organization and not used (see known gaps).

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
- **crt.sh slows lookups when it is down.** IOC-Inquest asks crt.sh for certificates even for an IP, retries it 3 times when it fails, and the result never affects the verdict. A failed crt.sh adds about 18s per IP; a 5-IP finding stays under the 120s timeout, at about 103s.
- **Thinner IP intel than the tool can give.** GreyNoise runs keyless (its free API key needs a work email), and VirusTotal is not queried for IPs.
- **VPC Block Public Access is bidirectional for the whole region.** Anything later run here with internet access, such as a cloud Wazuh server, needs an exclusion.

## Repo layout

| Path | What |
|---|---|
| `lambda/handler.py` | Remediation and alerting Lambda |
| `tests/test_handler.py` | Unit tests (`uv run pytest -q`) |
| `terraform/` | Logging, detection, remediation, hardening and Wazuh reader resources |
| `scripts/simulate.sh` | Attack simulations: `s3`, `policy`, `sg`, `trail`, `iam`, `cleanup` |
| `scripts/build_layer.sh` | Builds the IOC-Inquest Lambda layer |
| [`docs/TUTORIAL.md`](docs/TUTORIAL.md) | Step-by-step build guide |
| `../.github/workflows/ci.yml` | CI: pytest, `terraform fmt`/`validate` and Checkov, with no AWS credentials. Checkov findings not fixed are skipped inline with a reason |

## Cost and teardown

About $0–5/month in a quiet account; GuardDuty and Security Hub have 30-day free trials. A $10 budget alarm is part of the Terraform.

```bash
scripts/simulate.sh cleanup
terraform -chdir=terraform destroy
aws ssm delete-parameter --name /auto-remediation/ioc-inquest-keys
```

`force_destroy` is set on the logs bucket so teardown works. That's a lab-only choice.
