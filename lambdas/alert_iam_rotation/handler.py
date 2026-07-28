"""
Lambda: alert_iam_rotation
Triggered by: EventBridge rule watching for Security Hub finding IAM.3
Finding: IAM access keys should be rotated within 90 days
Action: Send SNS notification to security team — do NOT auto-rotate
        (rotating a key could break applications that depend on it)

Why alert instead of auto-fix?
Auto-rotating an access key immediately invalidates the old one.
If an application is using that key, it breaks instantly. The security
team needs to coordinate with the application owner before rotating.
This is an example of where human judgment must stay in the loop.
"""

import boto3
import json
import logging
import os

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# SNS topic ARN is passed as an environment variable — never hardcode ARNs
# This makes the Lambda reusable across accounts and environments
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")


def handler(event, context):
    """
    Parses the IAM key rotation finding and sends a formatted
    alert to the security team via SNS.
    """
    logger.info("Received IAM key rotation finding: %s", event)

    finding = event["detail"]["findings"][0]
    resource = finding["Resources"][0]

    # ----------------------------------------------------------------
    # STEP 1: Extract key details from the finding
    # The resource ID for an IAM user looks like:
    # arn:aws:iam::123456789012:user/john.doe
    # We parse the username from the end of the ARN.
    # ----------------------------------------------------------------
    user_arn = resource["Id"]
    username = user_arn.split("/")[-1]
    account_id = finding["AwsAccountId"]
    severity = finding["Severity"]["Label"]  # CRITICAL, HIGH, MEDIUM, LOW
    finding_title = finding["Title"]
    finding_description = finding.get("Description", "No description available")

    # ----------------------------------------------------------------
    # STEP 2: Get the age of the access key from the finding details
    # Security Hub includes resource details in the finding.
    # For IAM users, this includes their access key metadata.
    # ----------------------------------------------------------------

    # Try to get last rotation date from finding details
    # Security Hub stores this in the resource details
    compliance_status = finding.get("Compliance", {}).get("Status", "FAILED")
    finding_time = finding.get("CreatedAt", "Unknown")

    logger.info("IAM key rotation alert for user: %s (severity: %s)", username, severity)

    # ----------------------------------------------------------------
    # STEP 3: Build a clear, actionable alert message
    # A good security alert answers: What happened? Who is affected?
    # How urgent is it? What action is needed?
    # ----------------------------------------------------------------
    alert_message = {
        "alert_type": "IAM_KEY_ROTATION_REQUIRED",
        "severity": severity,
        "account_id": account_id,
        "affected_user": username,
        "user_arn": user_arn,
        "finding_title": finding_title,
        "description": finding_description,
        "compliance_status": compliance_status,
        "finding_detected_at": finding_time,
        "required_action": (
            f"Rotate access keys for IAM user '{username}' immediately. "
            "Coordinate with the key owner before rotation to prevent "
            "application downtime. After rotation, update all systems "
            "using the old key."
        ),
        "remediation_steps": [
            f"1. Identify all systems/applications using keys for user: {username}",
            "2. Generate new access key: aws iam create-access-key --user-name " + username,
            "3. Update all applications with the new key",
            "4. Test that applications work with the new key",
            "5. Deactivate the old key: aws iam update-access-key --status Inactive",
            "6. Delete the old key after confirming all systems work",
        ],
        "aws_console_link": (
            f"https://console.aws.amazon.com/iamv2/home#/users/details/{username}" "?section=security_credentials"
        ),
    }

    # ----------------------------------------------------------------
    # STEP 4: Send the alert to SNS
    # SNS (Simple Notification Service) fans the message out to all
    # subscribers — could be email, Slack (via webhook), PagerDuty, etc.
    # The security team configures the subscriptions separately.
    # ----------------------------------------------------------------
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN not set — logging alert only")
        logger.info("ALERT: %s", json.dumps(alert_message, indent=2))
        return {"statusCode": 200, "body": "Alert logged (no SNS topic configured)"}

    sns = boto3.client("sns")

    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=f"[{severity}] IAM Key Rotation Required: {username} in account {account_id}",
        Message=json.dumps(alert_message, indent=2),
        MessageAttributes={
            "severity": {
                "DataType": "String",
                "StringValue": severity,
            },
            "alert_type": {
                "DataType": "String",
                "StringValue": "IAM_KEY_ROTATION",
            },
        },
    )

    logger.info("Alert sent to SNS topic for user: %s", username)

    # ----------------------------------------------------------------
    # STEP 5: Update finding to NOTIFIED (not RESOLVED — it's not fixed yet)
    # NOTIFIED means "we know about this and are working on it"
    # Only mark RESOLVED after the key is actually rotated.
    # ----------------------------------------------------------------
    securityhub = boto3.client("securityhub")

    securityhub.batch_update_findings(
        FindingIdentifiers=[
            {
                "Id": finding["Id"],
                "ProductArn": finding["ProductArn"],
            }
        ],
        Workflow={"Status": "NOTIFIED"},
        Note={
            "Text": f"Alert sent to security team for key rotation: {username}",
            "UpdatedBy": "lambda-auto-remediation",
        },
    )

    logger.info("Finding updated to NOTIFIED in Security Hub")

    return {
        "statusCode": 200,
        "body": f"Alert sent for IAM key rotation: {username}",
    }
