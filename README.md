# Cloud Security

[![CI](https://github.com/CyberKoyo/Cloud_Security/actions/workflows/ci.yml/badge.svg)](https://github.com/CyberKoyo/Cloud_Security/actions/workflows/ci.yml)

AWS auto-remediation lab: risky changes (a public S3 bucket, SSH open to the internet, CloudTrail switched off) are caught from CloudTrail through EventBridge and fixed by a Lambda in seconds. Built in Terraform, scored against the AWS FSBP and CIS benchmarks in Security Hub, with GuardDuty threat-intel enrichment and alerts forwarded to Wazuh.

**→ [Full write-up, results and setup](aws-auto-remediation/README.md)**

This builds on my home SOC lab, [SIEM-Simulation](https://github.com/CyberKoyo/SIEM-Simulation): the same Wazuh manager on Proxmox that monitors its Active Directory domain also ingests the AWS logs here.
