def audit_zombie_instances(ec2_response):
    zombies = []
    waste_cost = 0

    for instance in ec2_response["Instances"]:
        try:
            # Strict lookup: Flags running servers with under 5% CPU
            if instance["State"] == "running" and instance["CPUUtilization"] < 5:
                zombies.append(instance["InstanceId"])
                waste_cost += instance["HourlyCost"]
        except KeyError:
            print("Warning: Missing key in EC2 record. Payload rejected.")

    return zombies, waste_cost


if __name__ == "__main__":
    # Mock AWS EC2 payload (swap with boto3 ec2_client.describe_instances() later)
    ec2_response = {
        "Account": "dev-environment",
        "Instances": [
            {"InstanceId": "i-001alpha", "State": "running", "HourlyCost": 1.25, "CPUUtilization": 85},
            {"InstanceId": "i-002beta", "State": "stopped", "HourlyCost": 0.50, "CPUUtilization": 0},
            {"InstanceId": "i-003gamma", "State": "running", "HourlyCost": 2.50, "CPUUtilization": 2},
            {"InstanceId": "i-004delta", "State": "running", "HourlyCost": 0.80, "CPUUtilization": 1},
            {"InstanceId": "i-005epsilon", "State": "terminated", "HourlyCost": 0.00, "CPUUtilization": 0}
        ]
    }

    zombies, waste_cost = audit_zombie_instances(ec2_response)
    print(f"Zombie Instances Identified: {zombies}")
    print(f"Total Wasted Hourly Cost: ${waste_cost:.2f}")