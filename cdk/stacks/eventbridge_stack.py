"""
Phase 3: EventBridge Stack
Creates EventBridge rules that watch for specific Security Hub findings
and trigger the appropriate Lambda for each finding type.

EventBridge is the glue between Security Hub and Lambda.
When Security Hub creates a finding matching a rule's pattern,
EventBridge automatically invokes the Lambda — no polling needed.
"""

import aws_cdk as cdk
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_lambda as lambda_
from constructs import Construct


class EventBridgeStack(cdk.Stack):
    """
    Creates 5 EventBridge rules, one per Security Hub finding type.
    Each rule matches a specific finding and routes it to the
    correct Lambda function.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        remediate_s3: lambda_.Function,
        remediate_sg_ssh: lambda_.Function,
        alert_iam_rotation: lambda_.Function,
        remediate_cloudtrail: lambda_.Function,
        alert_root_mfa: lambda_.Function,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ----------------------------------------------------------------
        # EventBridge Rule Pattern Explained:
        # Every Security Hub finding event looks like this:
        # {
        #   "source": ["aws.securityhub"],
        #   "detail-type": ["Security Hub Findings - Imported"],
        #   "detail": {
        #     "findings": [{
        #       "ProductFields": {
        #         "ControlId": ["S3.2"]   <- the specific finding ID
        #       },
        #       "Workflow": {
        #         "Status": ["NEW"]       <- only trigger on new findings
        #       }
        #     }]
        #   }
        # }
        # We filter on ControlId so each rule only fires for its
        # specific finding type — not every Security Hub event.
        # ----------------------------------------------------------------

        # Rule 1: S3 public access (finding S3.2)
        events.Rule(
            self,
            "S3PublicAccessRule",
            rule_name="security-hub-s3-public-access",
            description="Trigger remediation when S3 bucket has public access",
            event_pattern=events.EventPattern(
                source=["aws.securityhub"],
                detail_type=["Security Hub Findings - Imported"],
                detail={
                    "findings": {
                        "ProductFields": {
                            "ControlId": ["S3.2"],
                        },
                        "Workflow": {
                            "Status": ["NEW"],
                        },
                        "RecordState": ["ACTIVE"],
                    }
                },
            ),
            targets=[targets.LambdaFunction(remediate_s3)],
        )

        # Rule 2: Open SSH security group (finding EC2.19)
        events.Rule(
            self,
            "SgSshRule",
            rule_name="security-hub-sg-ssh",
            description="Trigger remediation when security group allows open SSH",
            event_pattern=events.EventPattern(
                source=["aws.securityhub"],
                detail_type=["Security Hub Findings - Imported"],
                detail={
                    "findings": {
                        "ProductFields": {
                            "ControlId": ["EC2.19"],
                        },
                        "Workflow": {
                            "Status": ["NEW"],
                        },
                        "RecordState": ["ACTIVE"],
                    }
                },
            ),
            targets=[targets.LambdaFunction(remediate_sg_ssh)],
        )

        # Rule 3: IAM key rotation (finding IAM.3)
        events.Rule(
            self,
            "IamKeyRotationRule",
            rule_name="security-hub-iam-key-rotation",
            description="Alert when IAM access key not rotated in 90 days",
            event_pattern=events.EventPattern(
                source=["aws.securityhub"],
                detail_type=["Security Hub Findings - Imported"],
                detail={
                    "findings": {
                        "ProductFields": {
                            "ControlId": ["IAM.3"],
                        },
                        "Workflow": {
                            "Status": ["NEW"],
                        },
                        "RecordState": ["ACTIVE"],
                    }
                },
            ),
            targets=[targets.LambdaFunction(alert_iam_rotation)],
        )

        # Rule 4: CloudTrail disabled (finding CloudTrail.1)
        events.Rule(
            self,
            "CloudTrailDisabledRule",
            rule_name="security-hub-cloudtrail-disabled",
            description="Trigger remediation when CloudTrail is disabled",
            event_pattern=events.EventPattern(
                source=["aws.securityhub"],
                detail_type=["Security Hub Findings - Imported"],
                detail={
                    "findings": {
                        "ProductFields": {
                            "ControlId": ["CloudTrail.1"],
                        },
                        "Workflow": {
                            "Status": ["NEW"],
                        },
                        "RecordState": ["ACTIVE"],
                    }
                },
            ),
            targets=[targets.LambdaFunction(remediate_cloudtrail)],
        )

        # Rule 5: Root MFA missing (finding IAM.9)
        events.Rule(
            self,
            "RootMfaRule",
            rule_name="security-hub-root-mfa",
            description="Alert when root account has no MFA",
            event_pattern=events.EventPattern(
                source=["aws.securityhub"],
                detail_type=["Security Hub Findings - Imported"],
                detail={
                    "findings": {
                        "ProductFields": {
                            "ControlId": ["IAM.9"],
                        },
                        "Workflow": {
                            "Status": ["NEW"],
                        },
                        "RecordState": ["ACTIVE"],
                    }
                },
            ),
            targets=[targets.LambdaFunction(alert_root_mfa)],
        )
