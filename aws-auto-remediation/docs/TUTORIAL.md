# Hybrid Cloud SIEM & Auto-Remediation Lab — Tutorial

You will build an AWS environment that **detects risky changes and fixes them within seconds**, enriches threats with your own **IOC-Inquest** tool, and streams everything into your existing **Wazuh SIEM on Proxmox** so cloud and on-prem telemetry live side by side.

What's provided: `lambda/handler.py` (the remediation function) and `tests/test_handler.py` (16 passing unit tests).
What you write: the Terraform, the attack-simulation script, the IOC-Inquest enrichment, the Wazuh config and rules, and CI. Each phase gives you a spec, hints, and a checkpoint so you know you're done.

---

## Contents

0. [Architecture](#architecture)
1. [Cost and safety rules](#cost-and-safety-rules)
2. [Learn the concepts (videos)](#learn-the-concepts-videos)
3. [Phase 0 — Account setup](#phase-0--account-setup-12h)
4. [Phase 1 — Understand the Lambda](#phase-1--understand-the-lambda-1h)
5. [Phase 2 — Terraform: logging foundation](#phase-2--terraform-logging-foundation-2h)
6. [Phase 3 — Terraform: detection and posture](#phase-3--terraform-detection-and-posture-2h)
7. [Phase 4 — Terraform: remediation pipeline](#phase-4--terraform-remediation-pipeline-3h)
8. [Phase 5 — Attack and measure](#phase-5--attack-and-measure-2h)
9. [Phase 6 — Harden and re-score](#phase-6--harden-and-re-score-23h)
10. [Phase 7 — IOC-Inquest enrichment](#phase-7--ioc-inquest-enrichment-34h)
11. [Phase 8 — Wazuh hybrid SIEM](#phase-8--wazuh-hybrid-siem-46h)
12. [Phase 9 — CI and publish](#phase-9--ci-and-publish-2h)
13. [Phase 10 — Teardown](#phase-10--teardown)
14. [Resume bullets](#resume-bullets)
15. [Troubleshooting](#troubleshooting)
16. [Stretch goals](#stretch-goals)

---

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
  PF[pfSense + Sysmon] --> W
```

Two speeds, on purpose:

| Path | Latency | Job |
|---|---|---|
| CloudTrail → EventBridge → Lambda | seconds | Prevent damage: fix it now |
| CloudTrail → S3 → Wazuh | 5–15 minutes | Investigate: correlate, hunt, report |

Being able to explain why you need both is an interview answer in itself.

### Final repo layout

```
aws-auto-remediation/
├── lambda/handler.py            # provided; you extend it in Phase 7
├── tests/test_handler.py        # provided; you add tests in Phase 7
├── terraform/                   # you write (Phases 2–4, 6–8)
│   ├── versions.tf  variables.tf  outputs.tf
│   ├── logging.tf  detection.tf  remediation.tf  hardening.tf  wazuh.tf
│   └── terraform.tfvars         # gitignored
├── scripts/simulate.sh          # you write (Phase 5)
├── scripts/build_layer.sh       # you write (Phase 7)
├── wazuh/ossec-aws.conf         # you write (Phase 8)
├── wazuh/local_rules.xml        # you write (Phase 8)
├── .github/workflows/ci.yml     # you write (Phase 9)
├── docs/TUTORIAL.md
└── README.md
```

---

## Cost and safety rules

| Item | Expected cost |
|---|---|
| CloudTrail (first management trail) | Free |
| GuardDuty | 30-day free trial, then cents/month in a quiet account |
| Security Hub (FSBP + CIS checks) | 30-day free trial, then roughly $0.001 per check |
| AWS Config (recorder + 5 rules) | ~$0.003 per configuration item + ~$0.001 per rule evaluation, so a few dollars a month at most |
| Lambda, EventBridge, SNS email, SSM standard parameter | Free tier |
| S3 log storage (30-day expiry) | Cents |
| Wazuh polling S3 / CloudWatch | Cents |
| **Total** | **About $0–5/month**; new accounts also get $100–200 in credits |

Prices change. Check each service's pricing page before you deploy.

**Rules you do not break:**

1. **Lab account only.** Auto-remediation revokes rules and locks buckets. Never point it at a work or shared account.
2. **Budget alarm before anything else** (Phase 4 adds it in Terraform; set one manually in Billing on day one too).
3. **No secrets in Git or Terraform state.** API keys go in SSM, created from the CLI. Access keys for Wazuh are created by hand, never by Terraform.
4. **Root user is for emergencies only**, and it gets MFA in the first ten minutes.
5. **`terraform destroy` when you stop working** for more than a few days. You can redeploy in minutes.

---

## Learn the concepts (videos)

Watch the "before" video for each phase. These are picked from YouTube search results by title and description. I haven't watched them, and some are a few years old, so the console may look different (Security Hub, for example, was renamed "Security Hub CSPM" in 2025). When a video and the docs disagree, trust the docs.

| Concept | Watch | Phase |
|---|---|---|
| IAM users, groups, roles, policies | [AWS IAM Tutorial for Beginners](https://www.youtube.com/watch?v=SoLW3NKO5Ec) · [IAM Roles and Policies Explained](https://www.youtube.com/watch?v=xObZL_Dn02s) | 0, 4 |
| IAM Identity Center (SSO login) | [AWS IAM Identity Center Tutorial](https://www.youtube.com/watch?v=Vo5ssaPBe38) | 0 |
| Terraform basics | [Getting Started with Terraform on AWS](https://www.youtube.com/watch?v=gZirQnwfCHo) (short) · [Complete Terraform Course](https://www.youtube.com/watch?v=7xngnjfIlK4) (deep) | 2 |
| CloudTrail | [What is AWS CloudTrail? (AWS Training)](https://www.youtube.com/watch?v=jncdEQNBi5s) · [Trail creation & delivery to S3](https://www.youtube.com/watch?v=LZgIRNED7N4) | 2 |
| AWS Config | [Enforce Compliance with AWS Config](https://www.youtube.com/watch?v=X_fznJtSyV8) | 3 |
| GuardDuty + Security Hub | [Threat management: GuardDuty & Security Hub (re:Invent)](https://www.youtube.com/watch?v=vhYsm5gq9jE) · [Security Hub Demo](https://www.youtube.com/watch?v=nBusvrDEjdk) · [GuardDuty Overview & Demo](https://www.youtube.com/watch?v=On6S5v40ObU) | 3 |
| Lambda + boto3 | [AWS Lambda Explained for Beginners](https://www.youtube.com/watch?v=i9HdH82yYhw) · [AWS Automation with Lambda + Python + Boto3](https://www.youtube.com/watch?v=pRMrbIfFI_A) | 1, 4 |
| EventBridge → Lambda | [Lambda Triggering with EventBridge Rules](https://www.youtube.com/watch?v=AsgsU7RLRf4) | 4 |
| Detection + remediation big picture | [Intro to Threat Detection and Remediation on AWS](https://www.youtube.com/watch?v=efxZXwQxIGk) · [Automating Incident Remediation with Config and Lambda](https://www.youtube.com/watch?v=VgxpkKJrWpY) | 4 |
| CloudWatch Logs Insights | [Logs Insights Tutorial](https://www.youtube.com/watch?v=HE7pNygqxKY) | 5 |
| Lambda layers | [AWS Lambda Layers Step by Step](https://www.youtube.com/watch?v=jXjMrWCpaI8) | 7 |
| SSM Parameter Store | [Parameter Store Tutorial](https://www.youtube.com/watch?v=zxi3M_rIE2k) · [Parameter Store via CLI (3 min)](https://www.youtube.com/watch?v=tDifo7I3NYU) | 7 |
| Wazuh + AWS | [Integrating AWS CloudTrail in Wazuh](https://www.youtube.com/watch?v=uUpAZ1gdEaM) · [Wazuh AWS Integration, Part 1](https://www.youtube.com/watch?v=QoaUiJBXq7c) | 8 |
| Wazuh custom rules | [Detection Engineering 02 — Test Rule](https://www.youtube.com/watch?v=1xg5tvZSPzE) · [Custom Detection Rules Lab](https://www.youtube.com/watch?v=p0ANQ5MlDXc) | 8 |

Reference docs you'll keep open: [Terraform AWS provider](https://registry.terraform.io/providers/hashicorp/aws/latest/docs), [AWS documentation](https://docs.aws.amazon.com/), [Wazuh documentation](https://documentation.wazuh.com/current/).

---

## Phase 0 — Account setup (1–2h)

**Goal:** a locked-down AWS account and a CLI you're logged into as a non-root admin.

1. Create an AWS account. Immediately: sign in as root → Security credentials → **assign MFA**.
2. Billing → Budgets → create a **$10 monthly cost budget** with email alerts. (Terraform adds a second one later; this one covers you before Terraform exists.)
3. Enable **IAM Identity Center**. Create a user for yourself, create a permission set from `AdministratorAccess`, assign it to your account. Sign out of root.
4. Install tools:
   - AWS CLI v2 (official installer)
   - Terraform ≥ 1.6 (HashiCorp's apt repository)
   - A Python 3.12 venv for tests: `python3 -m venv .venv && .venv/bin/pip install boto3 pytest`
5. Log in:
   ```bash
   aws configure sso          # profile name: lab, region: us-east-1
   export AWS_PROFILE=lab
   aws sts get-caller-identity
   ```

**Why us-east-1:** root console sign-in events are recorded there, and the root-login detection depends on them.

**Checkpoint:** `get-caller-identity` returns an ARN containing `AWSReservedSSO_AdministratorAccess`, not `root`.

---

## Phase 1 — Understand the Lambda (1h)

**Goal:** be able to explain every line of `lambda/handler.py` in an interview.

Read it top to bottom, then trace one event through it:

1. Someone runs `aws s3api delete-public-access-block --bucket X`.
2. CloudTrail records `DeleteBucketPublicAccessBlock` and EventBridge receives it as `{"source": "aws.s3", "detail": {"eventName": ..., "requestParameters": {"bucketName": "X"}}}`.
3. `handler()` routes on `source`/`eventName` → `remediate_s3()`.
4. It checks for the `auto-remediate=off` exemption tag. If the tags can't be read, it remediates anyway ("fail secure").
5. It re-applies all four Block Public Access settings, publishes to SNS, and prints one JSON line. That line is what Wazuh will ingest in Phase 8.

Things to notice:

- **`is_risky()`** only flags world-open rules on admin ports or all traffic. HTTPS from anywhere is fine.
- **`_walk()`** finds a key anywhere in nested JSON. It's used because `AuthorizeSecurityGroupIngress` and `ModifySecurityGroupRules` put the group ID in different places.
- **No infinite loop:** the Lambda calls `PutBucketPublicAccessBlock` and `RevokeSecurityGroupIngress`, and neither is in the EventBridge patterns you'll write. If you ever add one of them to a pattern, you've built a loop.
- **`latency_s`** is how long it took from the event to the fix finishing. It becomes a resume number.

Run the tests:

```bash
.venv/bin/pytest -q      # expect: 16 passed
```

**Exercise:** add port 5432 (Postgres) to the risky set with a new parametrized case in `test_is_risky`, run the tests, then revert or keep it. That's the loop you'll use in Phase 7.

---

## Phase 2 — Terraform: logging foundation (2h)

**Goal:** a CloudTrail trail delivering to a hardened S3 bucket.

### `versions.tf` / `variables.tf`

- `terraform { required_version = ">= 1.6" }` with providers `hashicorp/aws ~> 5.0` and `hashicorp/archive ~> 2.4`
- The `provider "aws"` block sets `region = var.region` and `default_tags` (`Project = var.project`), so every resource is tagged.
- Variables: `region` (default `us-east-1`), `project` (default `auto-remediation`), `alert_email` (no default), `budget_usd` (default `10`), `admin_ports` (default `"22,3389"`), `ioc_layer_zip` (default `""`).
- Put your email in `terraform.tfvars` and **gitignore it**.

### `logging.tf`

| Resource | Key settings | Why |
|---|---|---|
| `aws_s3_bucket` | name `"${var.project}-logs-${account_id}"` (use `data "aws_caller_identity"`), `force_destroy = true` | Globally unique name; `force_destroy` so teardown works. That's a lab-only choice, and worth saying so in the README |
| `aws_s3_bucket_public_access_block` | all four `true` | The log bucket must never be public |
| `aws_s3_bucket_lifecycle_configuration` | expire objects after 30 days | Keeps storage cost near zero |
| `aws_s3_bucket_policy` | see below | CloudTrail needs permission to write |
| `aws_cloudtrail` | `is_multi_region_trail = true`, `include_global_service_events = true`, `enable_log_file_validation = true`, `depends_on` the bucket policy | Multi-region catches attackers working in regions you don't use; validation proves the logs weren't tampered with |

Bucket policy statements (build with `data "aws_iam_policy_document"`):

| Sid | Principal | Action | Resource | Condition |
|---|---|---|---|---|
| CloudTrailAclCheck | `cloudtrail.amazonaws.com` | `s3:GetBucketAcl` | bucket ARN | `aws:SourceArn` = your trail ARN |
| CloudTrailWrite | `cloudtrail.amazonaws.com` | `s3:PutObject` | `bucket/AWSLogs/<account>/*` | `s3:x-amz-acl` = `bucket-owner-full-control`, plus `aws:SourceArn` |
| DenyInsecureTransport | `*` | `s3:*` (Deny) | bucket + `bucket/*` | `aws:SecureTransport` = `false` |

Build the trail ARN as a string (`arn:aws:cloudtrail:<region>:<account>:trail/<name>`). Referencing the trail resource from the bucket policy would create a dependency cycle.

**Checkpoint:**

```bash
terraform -chdir=terraform init && terraform -chdir=terraform apply
aws cloudtrail get-trail-status --name auto-remediation --query IsLogging   # true
```

Within about 15 minutes, `aws s3 ls s3://<bucket>/AWSLogs/ --recursive` shows `.json.gz` files.

---

## Phase 3 — Terraform: detection and posture (2h)

**Goal:** GuardDuty finding threats, Config recording every change, Security Hub scoring you against benchmarks.

### `detection.tf`

**GuardDuty**
- `aws_guardduty_detector`: `enable = true`, `finding_publishing_frequency = "FIFTEEN_MINUTES"`

**Security Hub**
- `aws_securityhub_account`: `enable_default_standards = false`, because you choose the standards explicitly.
- Two `aws_securityhub_standards_subscription` resources, each with `depends_on` the account:
  - FSBP: `arn:aws:securityhub:<region>::standards/aws-foundational-security-best-practices/v/1.0.0`
  - CIS: `arn:aws:securityhub:<region>::standards/cis-aws-foundations-benchmark/v/3.0.0`

**AWS Config** (Security Hub's checks depend on it)
- `aws_iam_role` that `config.amazonaws.com` can assume, with:
  - the managed policy `arn:aws:iam::aws:policy/service-role/AWS_ConfigRole` attached
  - an inline policy allowing `s3:PutObject` on `bucket/AWSLogs/<account>/Config/*` and `s3:GetBucketAcl` on the bucket
- `aws_config_configuration_recorder`: `recording_group { all_supported = true, include_global_resource_types = true }`
- `aws_config_delivery_channel` pointing at the logs bucket, with `depends_on` the recorder and the inline policy
- `aws_config_configuration_recorder_status`: `is_enabled = true`, with `depends_on` the delivery channel. Order matters: the recorder, then the channel, then turning recording on.
- `aws_config_config_rule` with `for_each` over these managed rule identifiers (`source { owner = "AWS", source_identifier = each.value }`):
  - `S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED`
  - `INCOMING_SSH_DISABLED`
  - `RESTRICTED_INCOMING_TRAFFIC`
  - `ROOT_ACCOUNT_MFA_ENABLED`
  - `CLOUD_TRAIL_ENABLED`

**Gotcha:** each region allows only one Config recorder and one GuardDuty detector. If an apply fails with "already exists", use `terraform import` rather than deleting anything.

**Checkpoint:**
- GuardDuty console → Summary shows the detector as enabled.
- Config console → Rules lists all five rules evaluating.
- Security Hub → Standards shows both subscribed. The score can take up to 24 hours to appear.

**Record your baseline:** when the scores appear, screenshot them and write down the FSBP and CIS percentages and the top failing controls. You'll need them in Phase 6.

---

## Phase 4 — Terraform: remediation pipeline (3h)

**Goal:** EventBridge routes risky events to the Lambda, which fixes them and emails you.

### `remediation.tf`

**SNS**
- `aws_sns_topic`
- `aws_sns_topic_subscription` with `protocol = "email"`, `endpoint = var.alert_email`. You must click the confirmation link in the email, or nothing gets delivered.

**Logs**
- `aws_cloudwatch_log_group` named `/aws/lambda/${var.project}`, `retention_in_days = 14`. Create it yourself so the retention applies and Terraform deletes it on teardown.

**Lambda IAM role (least privilege).** The trust policy lets `lambda.amazonaws.com` assume it. Permissions:

| Actions | Resource | Used by |
|---|---|---|
| `logs:CreateLogStream`, `logs:PutLogEvents` | `${log_group_arn}:*` | printing JSON |
| `s3:GetBucketTagging`, `s3:PutBucketPublicAccessBlock` | `arn:aws:s3:::*` | `remediate_s3` |
| `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules` | `*` (EC2 Describe calls don't support resource-level permissions) | `remediate_sg` |
| `ec2:RevokeSecurityGroupIngress` | `arn:aws:ec2:<region>:<account>:security-group/*` | `remediate_sg` |
| `cloudtrail:StartLogging` | your trail ARN | `remediate_trail` |
| `sns:Publish` | your topic ARN | alerts |

Every action here maps to one line of `handler.py`. If you can't point to the line, the permission shouldn't be there.

**Lambda function**
- `data "archive_file"` zips `../lambda/handler.py` into `build/lambda.zip`.
- `aws_lambda_function`:
  - `runtime = "python3.12"`, `handler = "handler.handler"`, `timeout = 60`, `memory_size = 256`
  - `source_code_hash` from the archive, so code changes get redeployed
  - `environment`: `TOPIC_ARN`, `ADMIN_PORTS`
  - `depends_on` the log group

**EventBridge.** Use `for_each` over a map of pattern name to `jsonencode(...)` string, creating:
- `aws_cloudwatch_event_rule`
- `aws_cloudwatch_event_target` pointing at the Lambda
- `aws_lambda_permission`: `principal = "events.amazonaws.com"`, `source_arn` = the rule ARN

The five patterns:

```jsonc
// s3-public
{"source": ["aws.s3"], "detail-type": ["AWS API Call via CloudTrail"],
 "detail": {"eventSource": ["s3.amazonaws.com"],
            "eventName": ["PutBucketAcl", "PutBucketPolicy", "DeleteBucketPublicAccessBlock"]}}

// sg-open
{"source": ["aws.ec2"], "detail-type": ["AWS API Call via CloudTrail"],
 "detail": {"eventSource": ["ec2.amazonaws.com"],
            "eventName": ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"]}}

// trail-stopped
{"source": ["aws.cloudtrail"], "detail-type": ["AWS API Call via CloudTrail"],
 "detail": {"eventName": ["StopLogging"]}}

// root-login
{"source": ["aws.signin"], "detail-type": ["AWS Console Sign In via CloudTrail"],
 "detail": {"userIdentity": {"type": ["Root"]}}}

// guardduty (medium severity and up)
{"source": ["aws.guardduty"], "detail-type": ["GuardDuty Finding"],
 "detail": {"severity": [{"numeric": [">=", 4]}]}}
```

**Budget**
- `aws_budgets_budget`: `COST`, `MONTHLY`, `limit_amount = var.budget_usd`
- Two notifications: 50% `ACTUAL` and 100% `FORECASTED`, sent to `var.alert_email`

**Outputs:** the logs bucket name, the Lambda name, the topic ARN and the log group name. You'll use them in later phases.

**Checkpoint:**

```bash
aws lambda invoke --function-name auto-remediation \
  --cli-binary-format raw-in-base64-out \
  --payload '{"source":"aws.test","detail":{}}' /dev/stdout
# → {"action": "ignored", ...}
```

---

## Phase 5 — Attack and measure (2h)

**Goal:** prove every remediation works and collect real timing numbers.

### Write `scripts/simulate.sh`

Spec:
- Starts with `set -euo pipefail`.
- Reads the account ID from `aws sts get-caller-identity`.
- Has these subcommands:

| Subcommand | Attack | Poll until | CLI you'll need |
|---|---|---|---|
| `s3` | create `remediation-test-<account>`, then delete its public access block | the block is back | `s3api create-bucket`, `s3api delete-public-access-block`, `s3api get-public-access-block` |
| `sg` | create `remediation-test-sg` in the default VPC, open 22/tcp to `0.0.0.0/0` | no world-open rule remains | `ec2 describe-vpcs --filters Name=is-default,Values=true`, `ec2 create-security-group`, `ec2 authorize-security-group-ingress`, `ec2 describe-security-group-rules` |
| `trail` | `cloudtrail stop-logging --name auto-remediation` | `IsLogging` is true again | `cloudtrail get-trail-status` |
| `cleanup` | delete the test bucket and SG | | `s3api delete-bucket`, `ec2 delete-security-group` |

Each attack should print the seconds from attack to fix. Bash's built-in `$SECONDS` is enough. Give up after 180 seconds with a clear failure message.

Outside us-east-1, `create-bucket` needs `--create-bucket-configuration LocationConstraint=<region>`.

### Run it

Run each attack about 10 times. Check that the email arrives for each one.

Then try these:
- Tag the test bucket `auto-remediate=off` and re-run `s3`. It should report "skipped".
- Generate sample GuardDuty findings:
  `aws guardduty create-sample-findings --detector-id <id> --finding-types Recon:EC2/PortProbeUnprotectedPort`
  Get `<id>` from `aws guardduty list-detectors`.
- Sign in as root once, with MFA, and confirm the alert email arrives. Then sign out.

### Measure

In the CloudWatch console, open Logs Insights on `/aws/lambda/auto-remediation`:

```
fields @timestamp, event_name, action, latency_s
| filter integration = "auto-remediation" and action = "remediated"
| stats count(*) as runs, pct(latency_s, 50) as p50, max(latency_s) as worst by event_name
```

You now have two numbers per attack:
- **Script time:** API call to fixed, end to end.
- **`latency_s`:** event received to fix done.

Put both in your README.

**Checkpoint:** every attack has been fixed automatically about 10 times, and you have the p50 times written down.

---

## Phase 6 — Harden and re-score (2–3h)

**Goal:** raise the Security Hub score and be able to explain each fix, and each accepted risk.

Typical FSBP and CIS failures in a new account, and the Terraform that fixes them (`hardening.tf`):

| Control (check your console for exact IDs) | Fix |
|---|---|
| S3.1: account-level Block Public Access | `aws_s3_account_public_access_block` |
| EC2.7: EBS default encryption | `aws_ebs_encryption_by_default` |
| EC2.2: default security group allows traffic | `aws_default_security_group` with no rules (adopts and empties the default VPC's group) |
| IAM password policy (CIS) | `aws_iam_account_password_policy` (min length 14, reuse prevention, etc.) |
| IAM.6: hardware MFA for root | You can't fix this in Terraform. Accept it and document it, or buy a security key |
| CloudTrail.2: encrypt the trail with KMS | Costs about $1/month for a customer-managed key. Do it, or accept the risk with a written reason |

Add an **"Accepted findings"** table to your README: control, why it's accepted, what compensates for it. This is real GRC thinking, and interviewers respond to it.

Enabling account-level Block Public Access doesn't break the `s3` simulation, because the remediation fires on the `DeleteBucketPublicAccessBlock` event itself.

**Checkpoint:** after the next Security Hub evaluation (up to 24h), record the new FSBP and CIS scores. Baseline → new score is a resume number.

---

## Phase 7 — IOC-Inquest enrichment (3–4h)

**Goal:** GuardDuty alerts arrive with an IOC-Inquest verdict for every remote IP.

### 7.1 Get API keys

Sign up for the free tiers of AbuseIPDB, VirusTotal, AlienVault OTX, GreyNoise Community and Censys. The environment variable names IOC-Inquest reads are in its `api/config.py`: `IPDB_KEY`, `TOTAL_KEY`, `OTX_KEY`, `GREYNOISE_KEY`, `CENSYS_KEY`.

### 7.2 Build the layer: `scripts/build_layer.sh`

Lambda layers must contain a `python/` directory with packages built for **Linux x86_64 and Python 3.12**, whatever machine you build on. The recipe:

```bash
pip wheel --no-deps -w build/wheels ~/Documents/Github/IOC-Inquest
pip install --target build/layer/python \
  --platform manylinux2014_x86_64 --implementation cp --python-version 3.12 \
  --only-binary=:all: build/wheels/ioc_inquest-*.whl
(cd build/layer && zip -qr ../ioc-layer.zip python)
```

- You build a wheel first because `--only-binary` can't build your project from source.
- Skip the `static` extra (YARA, pefile). IP lookups don't need it, and YARA's native library is painful in Lambda.
- Check that `build/ioc-layer.zip` is under 50 MB.

### 7.3 Store the keys in SSM, not Terraform

Terraform writes every value it manages into its state file in plain text, so the keys go in from the CLI:

```bash
umask 077
cat > keys.json   # paste {"IPDB_KEY": "...", "TOTAL_KEY": "...", ...}, then Ctrl-D
aws ssm put-parameter --name /auto-remediation/ioc-inquest-keys \
  --type SecureString --value file://keys.json
shred -u keys.json
```

### 7.4 Terraform changes

- `aws_lambda_layer_version` with `count = var.ioc_layer_zip == "" ? 0 : 1` and `compatible_runtimes = ["python3.12"]`
- On the function:
  - `layers = aws_lambda_layer_version.ioc[*].arn`
  - add environment variables `XDG_CACHE_HOME = "/tmp"` (IOC-Inquest's SQLite cache needs a writable directory, and `/tmp` is the only one in Lambda) and `IOC_KEYS_PARAM = "/auto-remediation/ioc-inquest-keys"`
- On the Lambda role: `ssm:GetParameter` on that one parameter's ARN. If you see `AccessDenied` on decrypt, add `kms:Decrypt`. You shouldn't need it with the default `aws/ssm` key.

### 7.5 Extend `handler.py` (you write this)

Spec for `enrich(ip)`:
1. Import `from ioc_inquest.cli import run_cli` inside a `try`. On `ImportError` (no layer attached), return `None`, so the function still works without the layer.
2. On first use, read `IOC_KEYS_PARAM` from SSM with `WithDecryption=True`, `json.loads` it, and `os.environ.update(...)`. Do this once per container, not per IP.
3. Run `asyncio.run(run_cli([ip, "-o", f"/tmp/ioc-{ip}.json"]))`. The return value is IOC-Inquest's exit code: 0 clean, 1 suspicious, 2 malicious, 3 unknown.
4. Read the JSON file and return `{"level": verdict["level"], "score": verdict["score"]}`.

Then in `on_guardduty()`:
- Enrich up to `MAX_ENRICH = 5` of the `remote_ips` (a module-level constant).
- Wrap **each** call in `try/except Exception` and record the error, because the alert must go out even if enrichment fails.
- Add a `threat_intel` dict, keyed by IP.
- Add a top-level `worst_verdict` field (MALICIOUS > SUSPICIOUS > UNKNOWN > CLEAN). Wazuh can't match on the IP-keyed dict, but it can match on a fixed field name.

Tests to add (add `ssm` to the `fake_clients` fixture first):
- With no layer importable, `enrich` returns `None` and the alert still sends.
- With a monkeypatched `run_cli` that writes a fake verdict file, `worst_verdict == "MALICIOUS"`.
- When `run_cli` raises, the alert still sends and the error is recorded.

### 7.6 Test it live

Sample GuardDuty findings use documentation-range IPs (198.51.100.x), so IOC-Inquest will correctly answer UNKNOWN. To see a real verdict, invoke with your own event:

```bash
aws lambda invoke --function-name auto-remediation --cli-binary-format raw-in-base64-out \
  --payload '{"source":"aws.guardduty","detail-type":"GuardDuty Finding","time":"2026-01-01T00:00:00Z",
              "detail":{"type":"UnauthorizedAccess:EC2/SSHBruteForce","severity":5,"title":"test",
                        "service":{"action":{"networkConnectionAction":{"remoteIpDetails":
                        {"ipAddressV4":"<an IP you already know is bad from AbuseIPDB>"}}}}}}' /dev/stdout
```

Things to measure and watch:
- **Cold-start time:** the `Init Duration` on the `REPORT` log line.
- **Per-IP lookup time.**
- **VirusTotal's free tier** is 4 requests/minute. IOC-Inquest's rate budget lives in `/tmp`, which resets on each cold start. That's a known limit; see the stretch goals.

**Checkpoint:** the alert email shows `threat_intel` and `worst_verdict` for a real IP.

---

## Phase 8 — Wazuh hybrid SIEM (4–6h)

**Goal:** CloudTrail and the Lambda's decisions show up in your Proxmox Wazuh next to pfSense and Sysmon, with custom cloud detections.

### 8.1 Read-only IAM user for Wazuh (`wazuh.tf`)

- `aws_iam_user` named `wazuh-reader`, plus a policy with:
  - `s3:ListBucket` on the logs bucket
  - `s3:GetObject` on `bucket/AWSLogs/*`
  - `logs:DescribeLogStreams`, `logs:GetLogEvents` on the Lambda log group (`arn` and `arn:*`)
- **Do not** create an access key in Terraform; it would land in state. Create it by hand:
  ```bash
  aws iam create-access-key --user-name wazuh-reader
  ```
- On the Wazuh manager VM, put the key in `/root/.aws/credentials` under a `[wazuh]` profile, then `chmod 600` it.
- **Know the trade-off:** this is a long-lived key on a home server. It's read-only and scoped to one bucket and one log group, and you should rotate it. The better answer (IAM Roles Anywhere) is a stretch goal. Be ready to say all of this in an interview.

### 8.2 Configure the module (`wazuh/ossec-aws.conf`)

Add this to `/var/ossec/etc/ossec.conf` on the manager:

```xml
<wodle name="aws-s3">
  <disabled>no</disabled>
  <interval>5m</interval>
  <run_on_start>yes</run_on_start>
  <skip_on_error>yes</skip_on_error>
  <bucket type="cloudtrail">
    <name>auto-remediation-logs-ACCOUNT_ID</name>
    <aws_profile>wazuh</aws_profile>
    <regions>us-east-1</regions>
    <only_logs_after>2026-NOV-24</only_logs_after>
  </bucket>
  <service type="cloudwatchlogs">
    <aws_profile>wazuh</aws_profile>
    <aws_log_groups>/aws/lambda/auto-remediation</aws_log_groups>
    <regions>us-east-1</regions>
    <only_logs_after>2026-NOV-24</only_logs_after>
  </service>
</wodle>
```

Set `only_logs_after` to your deploy date, then `systemctl restart wazuh-manager`.

Watch `/var/ossec/logs/ossec.log` for `aws-s3` lines:
- **`AccessDenied`** names the exact permission that's missing. Add it, and only it. Building least privilege one error at a time is a skill in itself.
- **`boto3` import errors:** install boto3 into Wazuh's embedded Python, following the Wazuh docs for your version.

**Checkpoint:** in the Wazuh dashboard, filter on `rule.groups: amazon`. Wazuh's built-in AWS rules should be firing on your CloudTrail events.

### 8.3 Rule development loop

Don't guess field names. Get them from real events:

1. Set `<logall_json>yes</logall_json>` in the `<global>` section of `ossec.conf` and restart.
2. Run a simulation, then find the raw event in `/var/ossec/logs/archives/archives.json`.
3. Paste the event into `/var/ossec/bin/wazuh-logtest`. It shows the decoded fields (for example `aws.eventName` and `aws.userIdentity.type`) and which rule matched.
4. Write your rule in `/var/ossec/etc/rules/local_rules.xml`, then re-test with `wazuh-logtest` until it fires.
5. **Turn `logall_json` back off.** It fills the disk.

For the Lambda's JSON lines, run the same loop. Check whether Wazuh decodes them as JSON with top-level fields (`integration`, `action`, `worst_verdict`) or wraps them in an `aws.*` structure, and write the rules to match what you actually see.

### 8.4 Rules to write (`wazuh/local_rules.xml`)

Here's one complete example. It's a child of Wazuh's built-in AWS rules, so it only sees events those rules already decoded:

```xml
<group name="aws,cloud,custom,">
  <rule id="100202" level="12">
    <if_group>amazon</if_group>
    <field name="aws.eventName">^StopLogging$|^DeleteTrail$|^UpdateTrail$</field>
    <description>AWS: CloudTrail logging stopped or modified by $(aws.userIdentity.arn)</description>
    <mitre><id>T1562.008</id></mitre>
  </rule>
</group>
```

Write the rest yourself:

| ID | Detects | Match on | Level | ATT&CK |
|---|---|---|---|---|
| 100200 | S3 bucket exposed | eventName `DeleteBucketPublicAccessBlock`, `PutBucketPolicy`, `PutBucketAcl` | 10 | T1530 |
| 100201 | Security group opened to the internet | eventName `AuthorizeSecurityGroupIngress` **and** `<match>0.0.0.0/0</match>` | 10 | T1562.007 |
| 100202 | CloudTrail tampering | (example above) | 12 | T1562.008 |
| 100203 | New access key | eventName `CreateAccessKey` | 8 | T1098.001 |
| 100204 | Root console sign-in | eventName `ConsoleLogin` + `aws.userIdentity.type` `Root` | 12 | T1078.004 |
| 100205 | Failed console sign-in | eventName `ConsoleLogin` + `aws.responseElements.ConsoleLogin` `Failure` | 5 | T1110 |
| 100206 | Console brute force | `frequency="5" timeframe="300"`, `<if_matched_sid>100205</if_matched_sid>`, `<same_field>aws.sourceIPAddress</same_field>` | 10 | T1110 |
| 100210 | Auto-remediation confirmed (from the Lambda log) | `integration` = `auto-remediation`, `action` = `remediated` | 3 | — |
| 100211 | GuardDuty finding (from the Lambda log) | `integration` = `auto-remediation`, `finding_type` present | 8 | — |
| 100212 | IOC-Inquest says malicious | `worst_verdict` = `MALICIOUS` | 13 | — |

Rule 100202 pairs with the Lambda: you'll see the `StopLogging` alert, then a `StartLogging` event seconds later from the remediation. Screenshot both on one timeline; it shows detection and response working together.

### 8.5 Simulate and measure

Add one subcommand to `simulate.sh`:
- `iam`: create a throwaway IAM user, create an access key for it, then delete both.

Do these by hand:
- Give a test IAM user a console password and sign in with the wrong password 5 times. That should fire 100205 ×5, then 100206.
- Re-run `s3`, `sg` and `trail`.

For each alert, work out the **detection latency**: the Wazuh alert timestamp minus `aws.eventTime`. Expect 5–15 minutes, which is your talking point versus the Lambda's seconds.

### 8.6 Dashboard

In the Wazuh dashboard, build a saved search and a visualization for `rule.id: 1002*` and `rule.groups: amazon`. Then build one dashboard with three panels: cloud alerts, pfSense denies and Sysmon detections. That screenshot is your "hybrid" proof.

**Checkpoint:** every rule in the table has fired at least once from a simulation, and the hybrid dashboard is screenshotted.

---

## Phase 9 — CI and publish (2h)

**Goal:** a public repo a recruiter can understand in 60 seconds.

1. `.gitignore`: `.terraform/`, `*.tfstate*`, `terraform.tfvars`, `build/`, `.venv/`, `__pycache__/`, `keys.json`.
2. `git init`, check `git status` for anything secret, then push to GitHub.
3. Write `.github/workflows/ci.yml`. Spec:
   - Trigger on push and pull request.
   - Job 1: set up Python 3.12, `pip install boto3 pytest`, `pytest -q`.
   - Job 2: set up Terraform, `terraform fmt -check -recursive`, `terraform init -backend=false`, `terraform validate`.
   - Job 3: Checkov against `terraform/`. Start in soft-fail mode, then fix each finding or skip it with an inline `#checkov:skip=CKV_...:reason` comment.
   - **No AWS credentials in CI.** Nothing here needs them.
4. `README.md`:
   - a one-paragraph pitch
   - the architecture diagram (copy the mermaid block above)
   - a GIF or screenshots of an attack being fixed
   - a **results table** with p50 fix times, the Security Hub before/after scores and detection latency
   - the accepted-findings table
   - cost and teardown steps
   - a link to this tutorial

---

## Phase 10 — Teardown

```bash
scripts/simulate.sh cleanup
terraform -chdir=terraform destroy
aws ssm delete-parameter --name /auto-remediation/ioc-inquest-keys
aws iam list-access-keys --user-name wazuh-reader   # should fail: user destroyed
```

- On the Wazuh manager, set the AWS module to `<disabled>yes</disabled>` and delete `/root/.aws/credentials`.
- The next day, check Billing → Bills, and confirm GuardDuty and Security Hub show as disabled in the console.
- To demo again later, `terraform apply` rebuilds everything in about 5 minutes. You'll need to put the SSM parameter and the Wazuh access key back by hand.

---

## Resume bullets

This entry replaces "SIEM Simulation Lab". Fill each placeholder from the phase shown. **Only write numbers you measured.**

**Hybrid Cloud SIEM & Auto-Remediation Lab** (AWS, Terraform, Python, Wazuh)
- Built an event-driven AWS auto-remediation pipeline (CloudTrail, EventBridge, Lambda/boto3) that closed public S3 buckets, world-open security groups and disabled audit logging in a **[p50 from Phase 5]s** median.
- Provisioned a CIS- and FSBP-benchmarked AWS account in Terraform (Config, GuardDuty, Security Hub) and raised the FSBP score from **[Phase 3 baseline]%** to **[Phase 6]%**, documenting accepted risks.
- Extended a Proxmox Wazuh SIEM to ingest CloudTrail and Lambda telemetry, writing **[N]** custom rules mapped to MITRE ATT&CK cloud techniques (T1562.008, T1098.001, T1078.004, T1110) and validated with scripted attacks.

Add under the existing IOC-Inquest entry:
- Packaged IOC-Inquest as an AWS Lambda layer to automatically enrich GuardDuty findings, raising SIEM alert severity on malicious verdicts.

Skills row: `Cloud: AWS (IAM, CloudTrail, GuardDuty, Security Hub, Config, Lambda, EventBridge, SSM), Terraform, GitHub Actions, Checkov`

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| No alert emails | Subscription not confirmed | SNS console → Subscriptions → confirm, or resend from the console |
| Attack done, Lambda never ran | Wrong region, or the rule pattern doesn't match | Check the EventBridge rule's Monitoring tab (`MatchedEvents`) and compare the pattern against the real event in CloudTrail Event history |
| Root-login alert missing | Root sign-in was recorded outside us-east-1 | Check CloudTrail Event history in us-east-1; deploy there |
| Lambda `AccessDenied` | Missing IAM action | The error names the action. Add exactly that one, on the narrowest resource |
| `ResourceInUseException` / "already exists" for Config or GuardDuty | One per region | Use `terraform import`; don't delete it in the console |
| Security Hub shows no score | First evaluation is still running | Wait up to 24h |
| Layer import error in Lambda | Built for the wrong platform | Re-run the build with the `--platform manylinux2014_x86_64 --python-version 3.12` flags |
| Enrichment times out | Slow sources, or cold start | Measure first; then lower `MAX_ENRICH` or raise the timeout |
| Wazuh shows nothing from AWS | Credentials, `only_logs_after`, or the bucket name | Read `ossec.log`; run the module by hand in debug mode (see `/var/ossec/wodles/aws/aws-s3 --help`) |
| Custom rule never fires | Wrong parent or field name | Re-run the `wazuh-logtest` loop with the real event |

---

## Stretch goals

- **Persist IOC-Inquest's cache and rate budget** in DynamoDB or S3, so cold starts don't reset the VirusTotal budget.
- **IAM Roles Anywhere** for Wazuh, replacing the long-lived access key with short-lived certificate-based credentials.
- **Human approval for destructive fixes:** use Step Functions to email an approve/deny link before revoking anything tagged `env=prod`.
- **Cross-source correlation:** a Wazuh rule that fires when the same IP shows up in a pfSense deny and a CloudTrail event within an hour.
- **Multi-account:** AWS Organizations with a delegated Security Hub/GuardDuty admin account. This is how real companies run it.
- **IAM Access Analyzer:** alert on policies that grant access outside the account.
