"""
Lambda: remediate_s3_public
Triggered by: EventBridge rule watching for Security Hub finding S3.2
Finding: S3 bucket should block public access at bucket level
Action: Enable Block Public Access on the offending bucket
"""

import boto3
import logging

# Set up logging so we can see what happened in CloudWatch
logger = logging.getLogger()
logger.setLevel(logging.INFO)


def handler(event, context):
    """
    Main entry point for the Lambda.

    'event' contains the full Security Hub finding from EventBridge.
    'context' contains Lambda runtime info (we don't use it here).

    The event structure follows ASFF - Amazon Security Finding Format.
    Every Security Hub finding looks the same regardless of which service
    generated it. This consistency is what makes auto-remediation possible.
    """
    logger.info("Received S3 public access finding: %s", event)

    # ----------------------------------------------------------------
    # STEP 1: Extract the finding details from the event
    # EventBridge wraps the finding inside event['detail']['findings']
    # We always take index [0] — one event = one finding
    # ----------------------------------------------------------------
    finding = event["detail"]["findings"][0]
    resources = finding["Resources"]

    # ----------------------------------------------------------------
    # STEP 2: Get the S3 bucket name from the resource ARN
    # Security Hub identifies resources by ARN (Amazon Resource Name).
    # S3 bucket ARNs look like: arn:aws:s3:::my-bucket-name
    # We split on ':::' and take the second part to get the bucket name.
    # ----------------------------------------------------------------
    bucket_arn = resources[0]["Id"]
    bucket_name = bucket_arn.split(":::")[-1]

    logger.info("Remediating bucket: %s", bucket_name)

    # ----------------------------------------------------------------
    # STEP 3: Fix the bucket — enable Block Public Access
    # This is the actual remediation. We call the S3 API to block
    # all forms of public access on this bucket.
    #
    # There are 4 settings, all set to True:
    # - BlockPublicAcls: reject ACLs that grant public access
    # - IgnorePublicAcls: ignore existing ACLs that grant public access
    # - BlockPublicPolicy: reject bucket policies that grant public access
    # - RestrictPublicBuckets: restrict access to buckets with public policies
    # ----------------------------------------------------------------
    s3 = boto3.client("s3")

    try:
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        logger.info("Successfully blocked public access on bucket: %s", bucket_name)

    except s3.exceptions.NoSuchBucket:
        logger.error("Bucket %s no longer exists — skipping", bucket_name)
        return {"statusCode": 404, "body": f"Bucket {bucket_name} not found"}

    except Exception as e:
        logger.error("Failed to remediate bucket %s: %s", bucket_name, str(e))
        raise

    # ----------------------------------------------------------------
    # STEP 4: Update the Security Hub finding to RESOLVED
    # If we don't update the finding, it stays ACTIVE forever even
    # after the problem is fixed. This closes the loop.
    # ----------------------------------------------------------------
    securityhub = boto3.client("securityhub")

    securityhub.batch_update_findings(
        FindingIdentifiers=[
            {
                "Id": finding["Id"],
                "ProductArn": finding["ProductArn"],
            }
        ],
        Workflow={"Status": "RESOLVED"},
        Note={
            "Text": f"Auto-remediated: blocked public access on {bucket_name}",
            "UpdatedBy": "lambda-auto-remediation",
        },
    )

    logger.info("Finding marked RESOLVED in Security Hub")

    return {
        "statusCode": 200,
        "body": f"Successfully remediated public access on bucket: {bucket_name}",
    }
