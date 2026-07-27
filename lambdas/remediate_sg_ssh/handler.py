"""
Lambda: remediate_sg_ssh
Triggered by: EventBridge rule watching for Security Hub finding EC2.19
Finding: Security groups should not allow unrestricted access to port 22
Action: Revoke the specific ingress rule that allows 0.0.0.0/0 on port 22

Why this matters: Open SSH is one of the most common attack vectors.
Attackers scan the internet for port 22 and attempt brute-force logins.
This Lambda closes that exposure automatically within minutes of detection.
"""

import boto3
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def handler(event, context):
    """
    Finds and removes ingress rules on port 22 that allow access
    from any IP address (0.0.0.0/0 for IPv4 or ::/0 for IPv6).
    """
    logger.info("Received SSH security group finding: %s", event)

    # ----------------------------------------------------------------
    # STEP 1: Extract the security group ID from the finding
    # Security group resource ARNs look like:
    # arn:aws:ec2:us-east-1:123456789012:security-group/sg-0abc123def456
    # We split on '/' and take the last part to get the SG ID.
    # ----------------------------------------------------------------
    finding = event["detail"]["findings"][0]
    resource = finding["Resources"][0]

    sg_arn = resource["Id"]
    sg_id = sg_arn.split("/")[-1]

    # Extract the AWS region from the finding so we call the right endpoint
    region = finding["Region"]

    logger.info("Remediating security group: %s in region: %s", sg_id, region)

    ec2 = boto3.client("ec2", region_name=region)

    # ----------------------------------------------------------------
    # STEP 2: Get the current rules for this security group
    # We need to see ALL ingress rules to find the offending one.
    # describe_security_groups returns the full SG details including
    # all IpPermissions (ingress rules).
    # ----------------------------------------------------------------
    try:
        response = ec2.describe_security_groups(GroupIds=[sg_id])
        security_group = response["SecurityGroups"][0]
        ip_permissions = security_group["IpPermissions"]

    except ec2.exceptions.ClientError as e:
        if e.response["Error"]["Code"] == "InvalidGroup.NotFound":
            logger.error("Security group %s not found — skipping", sg_id)
            return {"statusCode": 404, "body": f"Security group {sg_id} not found"}
        raise

    # ----------------------------------------------------------------
    # STEP 3: Find the specific rules that allow port 22 from anywhere
    # We build a list of rules to revoke. We look for:
    # - Protocol TCP (port 22 is TCP only)
    # - From port 22 to port 22 (exact port match)
    # - Source is 0.0.0.0/0 (any IPv4) OR ::/0 (any IPv6)
    #
    # We only remove the offending CIDRs, not the entire rule.
    # This means if the rule allows port 22 from 10.0.0.0/8 AND
    # 0.0.0.0/0, we only remove the 0.0.0.0/0 entry.
    # ----------------------------------------------------------------
    rules_to_revoke = []

    for perm in ip_permissions:
        # Check if this rule involves port 22
        from_port = perm.get("FromPort", 0)
        to_port = perm.get("ToPort", 0)
        protocol = perm.get("IpProtocol", "")

        if protocol == "tcp" and from_port <= 22 <= to_port:
            # Build a trimmed rule containing only the offending CIDRs
            revoke_perm = {
                "IpProtocol": "tcp",
                "FromPort": from_port,
                "ToPort": to_port,
                "IpRanges": [],
                "Ipv6Ranges": [],
            }

            # Check IPv4 ranges for 0.0.0.0/0
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    revoke_perm["IpRanges"].append({"CidrIp": "0.0.0.0/0"})
                    logger.info("Found open SSH rule (IPv4) on %s", sg_id)

            # Check IPv6 ranges for ::/0
            for ipv6_range in perm.get("Ipv6Ranges", []):
                if ipv6_range.get("CidrIpv6") == "::/0":
                    revoke_perm["Ipv6Ranges"].append({"CidrIpv6": "::/0"})
                    logger.info("Found open SSH rule (IPv6) on %s", sg_id)

            # Only add this permission if we found offending CIDRs
            if revoke_perm["IpRanges"] or revoke_perm["Ipv6Ranges"]:
                rules_to_revoke.append(revoke_perm)

    # ----------------------------------------------------------------
    # STEP 4: Revoke the offending rules
    # If no open rules found, log it and exit — another process may
    # have already fixed it (this is called idempotency).
    # ----------------------------------------------------------------
    if not rules_to_revoke:
        logger.info("No open SSH rules found on %s — already remediated", sg_id)
        return {"statusCode": 200, "body": "No action needed — already remediated"}

    ec2.revoke_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=rules_to_revoke,
    )

    logger.info(
        "Revoked %d open SSH rule(s) from security group %s",
        len(rules_to_revoke),
        sg_id,
    )

    # ----------------------------------------------------------------
    # STEP 5: Update Security Hub finding to RESOLVED
    # ----------------------------------------------------------------
    securityhub = boto3.client("securityhub", region_name=region)

    securityhub.batch_update_findings(
        FindingIdentifiers=[
            {
                "Id": finding["Id"],
                "ProductArn": finding["ProductArn"],
            }
        ],
        Workflow={"Status": "RESOLVED"},
        Note={
            "Text": f"Auto-remediated: removed open SSH access from {sg_id}",
            "UpdatedBy": "lambda-auto-remediation",
        },
    )

    logger.info("Finding marked RESOLVED in Security Hub")

    return {
        "statusCode": 200,
        "body": f"Successfully removed open SSH rules from {sg_id}",
    }
