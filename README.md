# AWS Cloud Auditors (Python FinOps & IAM Security)

Read-only Python automation for auditing AWS cloud cost waste and identity hygiene, built for Solutions Engineering and FinOps workflows. Pure audit functions stay decoupled from AWS `boto3` adapters and fall back cleanly to mock payloads when credentials are absent or restricted by organization guardrails (such as Service Control Policies).

## Business Problem & Stakeholders
* **Problem:** Unmonitored cloud spend and aging or unused IAM credentials create avoidable financial waste and security risk without lightweight, repeatable checks.
* **Stakeholders:** FinOps / Finance teams (cost visibility and waste reduction), Security / IAM teams (credential hygiene and least-privilege posture), and Engineering / Solutions teams (fast, low-friction diagnostics).

## Architecture & Resilience
* **Pure Audit Functions:** `audit_zombie_instances()` and `audit_iam_keys()` operate on structured records with defensive `KeyError` handling so malformed entries are flagged without crashing the run.
* **Per-Service Read-Only `boto3` Adapters (`live_aws_auditor.py`):** Authenticates via STS and separates EC2 (`describe_instances`) and IAM (`list_users` / `list_access_keys`) fetches so a permission or SCP deny on one service falls back independently without breaking the rest of the check.
* **Safe Local Execution:** Runs zero-cost read-only queries or local mock data without launching billable compute resources.
