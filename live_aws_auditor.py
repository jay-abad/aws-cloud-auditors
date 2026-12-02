from datetime import datetime, timezone
import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from ec2_zombie_auditor import audit_zombie_instances
from iam_key_auditor import audit_iam_keys


MOCK_EC2_PAYLOAD = {
    "Account": "mock-fallback",
    "Instances": [
        {"InstanceId": "i-001alpha", "State": "running", "HourlyCost": 1.25, "CPUUtilization": 85},
        {"InstanceId": "i-002beta", "State": "stopped", "HourlyCost": 0.50, "CPUUtilization": 0},
        {"InstanceId": "i-003gamma", "State": "running", "HourlyCost": 2.50, "CPUUtilization": 2},
        {"InstanceId": "i-004delta", "State": "running", "HourlyCost": 0.80, "CPUUtilization": 1},
        {"InstanceId": "i-005epsilon", "State": "terminated", "HourlyCost": 0.00, "CPUUtilization": 0},
    ],
}

MOCK_IAM_ACCOUNTS = {
    "acct-prod-core-01": {
        "Environment": "  PRODUCTION ",
        "ComplianceTier": "  STRICT ",
        "SecurityLead": "Marcus",
        "AccessKeys": [
            {"KeyId": "AKIA-PROD-991", "AgeDays": 120, "Status": "active", "UnusedPermissions": 14},
            {"KeyId": "AKIA-PROD-992", "AgeDays": 30, "Status": "active", "UnusedPermissions": 4},
            {"KeyId": "AKIA-PROD-993", "AgeDays": 210, "Status": "inactive", "UnusedPermissions": 22},
        ],
    },
    "acct-dev-sandbox-02": {
        "Environment": "development",
        "ComplianceTier": "strict",
        "SecurityLead": "Priya",
        "AccessKeys": [
            {"KeyId": "AKIA-DEV-101", "AgeDays": 300, "Status": "active", "UnusedPermissions": 45},
        ],
    },
    "acct-prod-internal-03": {
        "Environment": "production  ",
        "ComplianceTier": "standard  ",
        "SecurityLead": "Elena",
        "AccessKeys": [
            {"KeyId": "AKIA-INT-404", "AgeDays": 150, "Status": "active", "UnusedPermissions": 18},
        ],
    },
    "acct-prod-legacy-04": {
        "Environment": "PRODUCTION",
        "ComplianceTier": "STRICT",
    },
}


def fetch_live_ec2_payload(region="us-east-1"):
    """Read-only EC2 adapter: maps describe_instances() into ec2_zombie_auditor schema."""
    ec2_client = boto3.client("ec2", region_name=region)
    response = ec2_client.describe_instances()

    formatted_instances = []
    for reservation in response.get("Reservations", []):
        for instance in reservation.get("Instances", []):
            formatted_instances.append(
                {
                    "InstanceId": instance["InstanceId"],
                    "State": instance.get("State", {}).get("Name", "unknown"),
                    "HourlyCost": 0.0,
                    "CPUUtilization": 0.0,
                }
            )

    return {"Account": region, "Instances": formatted_instances}


def fetch_live_iam_payload(account_id):
    """Read-only IAM adapter: maps list_users() and list_access_keys() into iam_key_auditor schema."""
    iam_client = boto3.client("iam")
    users = iam_client.list_users().get("Users", [])
    now_utc = datetime.now(timezone.utc)
    live_keys = []

    for user in users:
        username = user["UserName"]
        keys_response = iam_client.list_access_keys(UserName=username)
        for key_meta in keys_response.get("AccessKeyMetadata", []):
            create_date = key_meta.get("CreateDate")
            age_days = (now_utc - create_date).days if create_date else 0
            live_keys.append(
                {
                    "KeyId": key_meta["AccessKeyId"],
                    "AgeDays": age_days,
                    "Status": key_meta.get("Status", "").strip().lower(),
                    "UnusedPermissions": 0,
                }
            )

    return {
        f"acct-{account_id}": {
            "Environment": "production",
            "ComplianceTier": "strict",
            "SecurityLead": "Jay Abad",
            "AccessKeys": live_keys,
        }
    }


def get_ec2_payload_safe(region="us-east-1"):
    try:
        return fetch_live_ec2_payload(region=region), "LIVE AWS"
    except (NoCredentialsError, BotoCoreError, ClientError) as err:
        reason = err.response["Error"]["Code"] if isinstance(err, ClientError) else err.__class__.__name__
        print(f"[INFO] EC2 fallback ({reason}) -> using mock EC2 payload.")
        return MOCK_EC2_PAYLOAD, "MOCK FALLBACK"


def get_iam_payload_safe(account_id):
    if not account_id:
        return MOCK_IAM_ACCOUNTS, "MOCK FALLBACK"
    try:
        return fetch_live_iam_payload(account_id), "LIVE AWS"
    except (NoCredentialsError, BotoCoreError, ClientError) as err:
        reason = err.response["Error"]["Code"] if isinstance(err, ClientError) else err.__class__.__name__
        print(f"[INFO] IAM fallback ({reason}) -> using mock IAM payload.")
        return MOCK_IAM_ACCOUNTS, "MOCK FALLBACK"


def run_audits(region="us-east-1", max_key_age=90):
    account_id = None
    try:
        account_id = boto3.client("sts").get_caller_identity()["Account"]
        print(f"Authenticated via STS -> AWS Account: {account_id}\n")
    except (NoCredentialsError, BotoCoreError, ClientError) as err:
        reason = err.response["Error"]["Code"] if isinstance(err, ClientError) else err.__class__.__name__
        print(f"[INFO] STS check skipped ({reason}); using mock fallbacks.\n")

    ec2_payload, ec2_mode = get_ec2_payload_safe(region=region)
    iam_payload, iam_mode = get_iam_payload_safe(account_id)

    zombies, waste_cost = audit_zombie_instances(ec2_payload)
    print(f"\n--- EC2 Audit ({ec2_mode}) ---")
    print(f"Instances Scanned      : {len(ec2_payload['Instances'])}")
    print(f"Zombie Instances       : {', '.join(zombies) or 'None'}")
    print(f"Wasted Hourly Cost     : ${waste_cost:.2f}")

    expired_keys, unused_perms, corrupted_accounts = audit_iam_keys(
        iam_payload, "production", max_key_age
    )
    print(f"\n--- IAM Key Audit ({iam_mode}) ---")
    print(f"Expired Active Keys    : {', '.join(expired_keys) or 'None'}")
    print(f"Total Unused Perms     : {unused_perms}")
    print(f"Corrupted Accounts     : {corrupted_accounts}")


if __name__ == "__main__":
    run_audits()
