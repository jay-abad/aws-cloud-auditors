def audit_iam_keys(accounts_catalog, target_env, max_key_age):
    clean_target_env = target_env.strip().lower()
    expired_active_keys = []
    total_unused_perms = 0
    corrupted_accounts = 0

    for account_id, account_config in accounts_catalog.items():
        try:
            clean_env = account_config["Environment"].strip().lower()
            clean_compliance_tier = account_config["ComplianceTier"].strip().lower()
            access_keys = account_config["AccessKeys"]

            if clean_target_env != clean_env or clean_compliance_tier != "strict":
                continue

            expired_active_keys.extend([
                key["KeyId"]
                for key in access_keys
                if key["Status"] == "active" and key["AgeDays"] > max_key_age
            ])

            total_unused_perms += sum(
                key["UnusedPermissions"]
                for key in access_keys
                if key["Status"] == "active"
            )

        except KeyError as missing_key:
            corrupted_accounts += 1
            print(f"[WARNING] {account_id} (Security Lead: {account_config.get('SecurityLead', 'Unassigned')}) Missing - {missing_key}")

    return expired_active_keys, total_unused_perms, corrupted_accounts


if __name__ == "__main__":
    # Mock AWS IAM payload (swap with boto3 iam_client calls later)
    iam_accounts = {
        "acct-prod-core-01": {
            "Environment": "  PRODUCTION ",
            "ComplianceTier": "  STRICT ",
            "SecurityLead": "Marcus",
            "AccessKeys": [
                {"KeyId": "AKIA-PROD-991", "AgeDays": 120, "Status": "active",   "UnusedPermissions": 14},
                {"KeyId": "AKIA-PROD-992", "AgeDays": 30,  "Status": "active",   "UnusedPermissions": 4},
                {"KeyId": "AKIA-PROD-993", "AgeDays": 210, "Status": "inactive", "UnusedPermissions": 22}
            ]
        },
        "acct-dev-sandbox-02": {
            "Environment": "development",
            "ComplianceTier": "strict",
            "SecurityLead": "Priya",
            "AccessKeys": [
                {"KeyId": "AKIA-DEV-101", "AgeDays": 300, "Status": "active", "UnusedPermissions": 45}
            ]
        },
        "acct-prod-internal-03": {
            "Environment": "production  ",
            "ComplianceTier": "standard  ",
            "SecurityLead": "Elena",
            "AccessKeys": [
                {"KeyId": "AKIA-INT-404", "AgeDays": 150, "Status": "active", "UnusedPermissions": 18}
            ]
        },
        "acct-prod-legacy-04": {
            "Environment": "PRODUCTION",
            "ComplianceTier": "STRICT"
            # Corrupted payload: missing AccessKeys and SecurityLead
        }
    }

    expired_keys, unused_perms, corrupted = audit_iam_keys(iam_accounts, "  PRODUCTION ", 90)
    print("\n--- IAM Strict Production Key Audit Summary ---")
    print(f"Expired Active Keys      : {', '.join(expired_keys) or 'None'}")
    print(f"Total Unused Permissions : {unused_perms}")
    print(f"Corrupted Accounts       : {corrupted}")