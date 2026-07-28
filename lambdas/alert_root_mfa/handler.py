"""
Lambda: alert_root_mfa
Triggered by: EventBridge rule watching for Security Hub finding IAM.9
Finding: Root account should have MFA enabled
Action: Send CRITICAL alert — this cannot be auto-remediated

Why this cannot be auto-fixed:
Enabling MFA on the root account requires physical access to the root
login and a hardware/virtual MFA device. There is no AWS API to
programmatically enable root MFA. A human must log in as root and
configure it manually. Our job is to make sure that happens urgently.

The root account should almost never be used in a properly configured
AWS environment. Seeing this finding means the account was either
never properly secured, or root credentials may have been compromised.
"""

import boto3
import json
import logging
import os

logger = logging.getLogger()
logger.setLevel(logging.INFO)

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")


def handler(event, context):
    """
    Sends a CRITICAL priority alert for missing root MFA.
    Escalates immediately — this finding should never be ignored.
    """
    logger.info("Received root MFA finding: %s", event)

    finding = event["detail"]["findings"][0]
    account_id = finding["AwsAccountId"]
    region = finding["Region"]
    severity = finding["Severity"]["Label"]
    finding_time = finding.get("CreatedAt", "Unknown")

    # ----------------------------------------------------------------
    # STEP 1: Determine urgency level
    # Root without MFA is always CRITICAL regardless of what Security
    # Hub labels it. We override to ensure it gets treated with
    # maximum urgency in downstream alerting systems.
    # ----------------------------------------------------------------
    urgency = "CRITICAL"
    logger.warning("CRITICAL: Root account MFA not enabled in account %s", account_id)

    # ----------------------------------------------------------------
    # STEP 2: Check if this might indicate root credential compromise
    # Query CloudTrail for recent root login events.
    # If root logged in recently AND MFA is disabled, the risk is
    # significantly higher — potential active compromise.
    # ----------------------------------------------------------------
    recent_root_activity = False
    root_login_time = None

    try:
        cloudtrail = boto3.client("cloudtrail", region_name=region)

        # Look up root API calls in the last 24 hours
        events = cloudtrail.lookup_events(
            LookupAttributes=[
                {
                    "AttributeKey": "Username",
                    "AttributeValue": "root",
                }
            ],
            MaxResults=5,
        )

        if events.get("Events"):
            recent_root_activity = True
            root_login_time = events["Events"][0].get("EventTime", "Unknown")
            logger.warning(
                "Recent root activity detected in account %s at %s",
                account_id,
                root_login_time,
            )

    except Exception as e:
        logger.warning("Could not check CloudTrail for root activity: %s", str(e))

    # ----------------------------------------------------------------
    # STEP 3: Build the alert — include all context needed to act
    # A good critical alert gives the on-call engineer everything
    # they need without having to look anything up.
    # ----------------------------------------------------------------
    alert_message = {
        "alert_type": "ROOT_MFA_MISSING",
        "urgency": urgency,
        "severity": severity,
        "account_id": account_id,
        "finding_detected_at": finding_time,
        "recent_root_activity_detected": recent_root_activity,
        "last_root_activity": str(root_login_time) if root_login_time else "None detected",
        "risk_assessment": (
            "CRITICAL: AWS root account has no MFA protection. "
            "Root has unrestricted access to all resources and cannot "
            "be restricted by IAM policies or SCPs. "
            + (
                "WARNING: Recent root account activity detected — "
                "possible active compromise. Investigate immediately."
                if recent_root_activity
                else "No recent root activity detected."
            )
        ),
        "immediate_actions": [
            "1. Log into AWS console as root user",
            "2. Go to: My Security Credentials > Multi-factor Authentication",
            "3. Enable a virtual or hardware MFA device on the root account",
            "4. If root credentials may be compromised, immediately rotate them",
            "5. After enabling MFA, review CloudTrail for unauthorized root activity",
            "6. Consider generating a new root password after enabling MFA",
        ],
        "aws_console_link": ("https://console.aws.amazon.com/iam/home#/security_credentials"),
        "why_this_matters": (
            "Root account bypasses all IAM policies, SCPs, and permission "
            "boundaries. An attacker with root access can delete all "
            "resources, disable security controls, exfiltrate all data, "
            "and lock out all other users. This is the highest possible "
            "risk finding in an AWS environment."
        ),
    }

    logger.info("Alert payload: %s", json.dumps(alert_message, indent=2))

    # ----------------------------------------------------------------
    # STEP 4: Send the alert via SNS
    # For root MFA findings, we use a different Subject prefix ([CRITICAL])
    # to ensure it bypasses any severity-based alert filtering and
    # reaches on-call engineers immediately.
    # ----------------------------------------------------------------
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN not set — logging alert only")
        logger.critical("ROOT MFA ALERT: %s", json.dumps(alert_message, indent=2))
        return {"statusCode": 200, "body": "Alert logged (no SNS topic configured)"}

    sns = boto3.client("sns")

    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=(
            f"[CRITICAL] Root Account MFA Missing — AWS Account {account_id} "
            + ("⚠️ RECENT ROOT ACTIVITY DETECTED" if recent_root_activity else "")
        ),
        Message=json.dumps(alert_message, indent=2),
        MessageAttributes={
            "severity": {
                "DataType": "String",
                "StringValue": "CRITICAL",
            },
            "alert_type": {
                "DataType": "String",
                "StringValue": "ROOT_MFA_MISSING",
            },
            "requires_immediate_action": {
                "DataType": "String",
                "StringValue": "true",
            },
        },
    )

    logger.info("CRITICAL alert sent to SNS for account %s", account_id)

    # ----------------------------------------------------------------
    # STEP 5: Update finding to NOTIFIED — cannot auto-resolve this one
    # This finding only resolves when a human enables root MFA.
    # Security Hub will automatically update it when the control passes.
    # ----------------------------------------------------------------
    securityhub = boto3.client("securityhub", region_name=region)

    securityhub.batch_update_findings(
        FindingIdentifiers=[
            {
                "Id": finding["Id"],
                "ProductArn": finding["ProductArn"],
            }
        ],
        Workflow={"Status": "NOTIFIED"},
        Note={
            "Text": (
                f"CRITICAL alert sent to security team. "
                f"Recent root activity: {recent_root_activity}. "
                "Manual remediation required — enable MFA on root account."
            ),
            "UpdatedBy": "lambda-auto-remediation",
        },
    )

    logger.info("Finding updated to NOTIFIED in Security Hub")

    return {
        "statusCode": 200,
        "body": f"Critical root MFA alert sent for account {account_id}",
    }
