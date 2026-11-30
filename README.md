# AWS Cloud Auditors (Python FinOps & IAM Security)

Standalone Python automation scripts built to audit AWS infrastructure telemetry for cloud cost waste and identity compliance risks. Each script includes built-in mock AWS JSON payloads for zero-credential local execution and is structured for drop-in `boto3` integration.

## Scripts Included

### 1. `ec2_zombie_auditor.py` — EC2 FinOps Zombie Auditor
* **Business Problem:** Idle "zombie" EC2 instances left running at near-zero CPU utilization generate recurring, unmonitored cloud overspend.
* **How It Works:** Inspects EC2 instance payloads, flags instances where `State == "running"` and `CPUUtilization < 5%`, calculates total wasted hourly spend, and isolates malformed records with loop-scoped `KeyError` exception handling.
* **Run Locally:** `python3 ec2_zombie_auditor.py`

### 2. `iam_key_auditor.py` — Parameterized IAM Access Key & Session Hygiene Auditor
* **Business Problem:** Stale active IAM access keys and over-permissioned identities increase blast radius in production environments.
* **How It Works:** Normalizes environment and compliance tier inputs, filters strict production accounts via guard clauses, isolates active access keys exceeding a configurable age threshold (`90` days), aggregates unused permissions across active keys, and logs missing-key alerts without halting the audit.
* **Run Locally:** `python3 iam_key_auditor.py`

## Sample Terminal Output

```text
Zombie Instances Identified: ['i-003gamma', 'i-004delta']
Total Wasted Hourly Cost: $3.30

[WARNING] acct-prod-legacy-04 (Security Lead: Unassigned) Missing - 'AccessKeys'
--- IAM Strict Production Key Audit Summary ---
Expired Active Keys      : AKIA-PROD-991
Total Unused Permissions : 18
Corrupted Accounts       : 1
