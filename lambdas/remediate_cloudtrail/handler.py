"""
Lambda: remediate_cloudtrail
Triggered by: EventBridge rule watching for Security Hub finding CloudTrail.1
Finding: CloudTrail should be enabled and configured with S3 bucket
Action: Re-enable the CloudTrail trail that was disabled

Why this is critical:
CloudTrail logs every API call made in your AWS account — who did what,
when, from where. Attackers disable it to cover their tracks. This Lambda
re-enables it within minutes, minimizing the window of unlogged activity.

This is one of the highest-priority auto-remediations in any AWS environment.
The SCP we wrote in Phase 1 prevents disabling CloudTrail at the
organizational level — but this Lambda is a defense-in-depth measure
for accounts not yet under the SCP.
"""

import boto3
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def handler(event, context):
    """
    Re-enables a CloudTrail trail that was stopped or disabled.
    Also verifies the trail is logging to S3 and alerts if the
    S3 bucket itself has been tampered with.
    """
    logger.info("Received CloudTrail disabled finding: %s", event)

    finding = event["detail"]["findings"][0]
    resource = finding["Resources"][0]
    account_id = finding["AwsAccountId"]
    region = finding["Region"]

    # ----------------------------------------------------------------
    # STEP 1: Extract the trail ARN from the finding
    # CloudTrail resource ARNs look like:
    # arn:aws:cloudtrail:us-east-1:123456789012:trail/my-trail-name
    # We extract the trail name from the end.
    # ----------------------------------------------------------------
    trail_arn = resource["Id"]
    trail_name = trail_arn.split("/")[-1]

    logger.info(
        "CloudTrail '%s' disabled in account %s — remediating",
        trail_name,
        account_id,
    )

    cloudtrail = boto3.client("cloudtrail", region_name=region)

    # ----------------------------------------------------------------
    # STEP 2: Get the current trail status before acting
    # We need to confirm it's actually stopped (not a false positive)
    # and get the S3 bucket it logs to (for validation).
    # ----------------------------------------------------------------
    try:
        trail_response = cloudtrail.get_trail(Name=trail_arn)
        trail = trail_response["Trail"]
        s3_bucket = trail.get("S3BucketName", "Unknown")

        status_response = cloudtrail.get_trail_status(Name=trail_arn)
        is_logging = status_response.get("IsLogging", False)

    except cloudtrail.exceptions.TrailNotFoundException:
        logger.error("Trail %s not found — it may have been deleted", trail_arn)
        return {"statusCode": 404, "body": f"Trail {trail_name} not found"}

    # ----------------------------------------------------------------
    # STEP 3: Re-enable logging if it's actually stopped
    # Check before acting — idempotency principle.
    # If it's already logging, someone else fixed it — skip gracefully.
    # ----------------------------------------------------------------
    if is_logging:
        logger.info(
            "Trail %s is already logging — no action needed (idempotent)",
            trail_name,
        )
    else:
        cloudtrail.start_logging(Name=trail_arn)
        logger.info(
            "Re-enabled logging on trail '%s' (was logging to S3 bucket: %s)",
            trail_name,
            s3_bucket,
        )

    # ----------------------------------------------------------------
    # STEP 4: Verify the S3 bucket is accessible
    # A sophisticated attacker might disable CloudTrail AND delete the
    # S3 bucket. Re-enabling logging without a valid bucket causes
    # silent failure — logs appear to run but go nowhere.
    # ----------------------------------------------------------------
    s3 = boto3.client("s3")
    bucket_accessible = True

    try:
        s3.head_bucket(Bucket=s3_bucket)
        logger.info("CloudTrail S3 bucket '%s' is accessible", s3_bucket)

    except Exception as e:
        bucket_accessible = False
        logger.error(
            "CloudTrail S3 bucket '%s' is NOT accessible: %s — " "logs may be lost even though trail is re-enabled",
            s3_bucket,
            str(e),
        )

    # ----------------------------------------------------------------
    # STEP 5: Update Security Hub finding
    # If the bucket is accessible and we re-enabled logging: RESOLVED
    # If the bucket is inaccessible: NOTIFIED (needs human attention)
    # ----------------------------------------------------------------
    securityhub = boto3.client("securityhub", region_name=region)

    if bucket_accessible:
        workflow_status = "RESOLVED"
        note_text = (
            f"Auto-remediated: re-enabled CloudTrail '{trail_name}'. "
            f"Logging to S3 bucket '{s3_bucket}' confirmed accessible."
        )
    else:
        workflow_status = "NOTIFIED"
        note_text = (
            f"Partial remediation: re-enabled CloudTrail '{trail_name}' "
            f"but S3 bucket '{s3_bucket}' may be inaccessible. "
            "Manual investigation required."
        )

    securityhub.batch_update_findings(
        FindingIdentifiers=[
            {
                "Id": finding["Id"],
                "ProductArn": finding["ProductArn"],
            }
        ],
        Workflow={"Status": workflow_status},
        Note={
            "Text": note_text,
            "UpdatedBy": "lambda-auto-remediation",
        },
    )

    logger.info("Finding updated to %s in Security Hub", workflow_status)

    return {
        "statusCode": 200,
        "body": (f"CloudTrail '{trail_name}' re-enabled. " f"S3 bucket accessible: {bucket_accessible}"),
    }
