# Cloud Security

[![CI](https://github.com/CyberKoyo/Cloud_Security/actions/workflows/ci.yml/badge.svg)](https://github.com/CyberKoyo/Cloud_Security/actions/workflows/ci.yml)

Cloud security projects, one folder each. They build on my home SOC lab, [SIEM-Simulation](https://github.com/CyberKoyo/SIEM-Simulation): its Wazuh manager on Proxmox also ingests the cloud logs.

| Project | Cloud | What it does |
|---|---|---|
| [aws-auto-remediation](aws-auto-remediation/README.md) | AWS | Risky changes (a public S3 bucket, SSH open to the internet, CloudTrail switched off) are caught from CloudTrail through EventBridge and fixed by a Lambda in seconds. Terraform, Security Hub FSBP/CIS scoring, GuardDuty threat-intel enrichment, alerts in Wazuh. |
