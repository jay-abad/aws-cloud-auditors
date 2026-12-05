# AWS NAT Gateway & S3 Data Transfer Leak Auditor
# Business Context: AWS charges $0.045/GB processed through a NAT Gateway—even for
# private subnet traffic going to S3 in the same Region (which is $0.00 via an S3 VPC Gateway Endpoint).

nat_telemetry = {
    "nat-01a": {"Environment": "  PRODUCTION ", "Team": "  DataEng ", "S3TrafficGB": 4200, "HasS3Endpoint": False},
    "nat-02b": {"Environment": "production",    "Team": "Payments",   "S3TrafficGB": 1800, "HasS3Endpoint": True},
    "nat-03c": {"Environment": "  staging ",    "Team": "DataEng",    "S3TrafficGB": 3000, "HasS3Endpoint": False},
    "nat-04d": {"Environment": "PRODUCTION ",   "Team": "dataeng  ",  "S3TrafficGB": 2500, "HasS3Endpoint": False},
    "nat-05e": {"Environment": "production",    "Team": "  Identity", "S3TrafficGB": 1200, "HasS3Endpoint": False},
    "nat-06f": {"Environment": "PRODUCTION",    "Team": "Checkout"}   # Corrupted payload: missing S3TrafficGB & HasS3Endpoint
}

# Write your pure Python function below:

def audit_nat_s3_leaks(nat_catalog, target_env):
    clean_target_env = target_env.strip().lower()
    team_summary = {}
    corrupted_count = 0
    
    for nat_id, config in nat_catalog.items():
        try:
            clean_env = config["Environment"].strip().lower()
            clean_team = config["Team"].strip().lower()
            s3_gb = config["S3TrafficGB"]
            has_s3_endpoint = config["HasS3Endpoint"]
            
            if clean_env != clean_target_env or has_s3_endpoint:
                continue
            
            
            monthly_waste = s3_gb * 0.045
            
            if clean_team not in team_summary:
                team_summary[clean_team] = {"gateway_count": 0, "wasted_spend": 0.0}
                
            team_summary[clean_team]["gateway_count"] += 1
            team_summary[clean_team]["wasted_spend"] += monthly_waste
            
        except KeyError as missing_key:
            corrupted_count += 1
            print(f"[WARNING] {nat_id} (Team: {config.get('Team', 'Unassigned')}) Missing - {missing_key}")
            
    return team_summary, corrupted_count

summary, corrupted = audit_nat_s3_leaks(nat_telemetry, "production")

print("\n--- NAT S3 Leaks Audit Summary ---")
for team, metrics in summary.items():


    print(f"Team: {team} | Leaking Gateways: {metrics['gateway_count']} | Monthly Waste: ${metrics['wasted_spend']:.2f}")
print(f"Corrupted Records Flagged: {corrupted}")
