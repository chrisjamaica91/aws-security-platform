"""
Phase 3: Lambda Stack
Deploys all 5 auto-remediation and alerting Lambda functions.
Configures IAM execution roles with least-privilege permissions.
Sets up CloudWatch log groups with retention policies.

Each Lambda gets only the permissions it needs — nothing more.
This is the principle of least privilege applied to serverless functions.
"""

import aws_cdk as cdk
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_sns as sns
from constructs import Construct


class LambdaStack(cdk.Stack):
    """
    Creates 5 Lambda functions for Security Hub auto-remediation.
    Exposes function references as properties so EventBridgeStack
    can add them as targets for EventBridge rules.
    """

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ----------------------------------------------------------------
        # STEP 1: SNS Topic for alerts
        # All alert Lambdas publish to this topic.
        # Security team subscribes their email/Slack/PagerDuty here.
        # ----------------------------------------------------------------
        self.alert_topic = sns.Topic(
            self,
            "SecurityAlertTopic",
            display_name="Security Hub Auto-Remediation Alerts",
            topic_name="security-hub-alerts",
        )

        cdk.CfnOutput(
            self,
            "AlertTopicArn",
            value=self.alert_topic.topic_arn,
            description="SNS topic ARN for security alerts — subscribe here",
            export_name="SecurityAlertTopicArn",
        )

        # ----------------------------------------------------------------
        # STEP 2: Shared Lambda configuration
        # All 5 Lambdas use Python 3.12, 128MB memory, 60s timeout.
        # These defaults suit lightweight remediation functions well.
        # ----------------------------------------------------------------
        common_env = {
            "SNS_TOPIC_ARN": self.alert_topic.topic_arn,
            "LOG_LEVEL": "INFO",
        }

        # ----------------------------------------------------------------
        # STEP 3: Deploy each Lambda function
        # lambda_.Code.from_asset() points to the folder containing
        # handler.py — CDK zips it and uploads to S3 automatically.
        # handler="handler.handler" means: file 'handler.py', function 'handler'
        # ----------------------------------------------------------------

        # Lambda 1: Remediate S3 public access
        self.remediate_s3 = lambda_.Function(
            self,
            "RemediateS3Public",
            function_name="security-hub-remediate-s3-public",
            runtime=lambda_.Runtime.PYTHON_3_12,
            code=lambda_.Code.from_asset("../lambdas/remediate_s3_public"),
            handler="handler.handler",
            timeout=cdk.Duration.seconds(60),
            memory_size=128,
            environment=common_env,
            description="Auto-remediate S3 buckets with public access enabled",
        )

        # Lambda 2: Remediate open SSH security groups
        self.remediate_sg_ssh = lambda_.Function(
            self,
            "RemediateSgSsh",
            function_name="security-hub-remediate-sg-ssh",
            runtime=lambda_.Runtime.PYTHON_3_12,
            code=lambda_.Code.from_asset("../lambdas/remediate_sg_ssh"),
            handler="handler.handler",
            timeout=cdk.Duration.seconds(60),
            memory_size=128,
            environment=common_env,
            description="Auto-remediate security groups with open SSH access",
        )

        # Lambda 3: Alert on IAM key rotation
        self.alert_iam_rotation = lambda_.Function(
            self,
            "AlertIamRotation",
            function_name="security-hub-alert-iam-rotation",
            runtime=lambda_.Runtime.PYTHON_3_12,
            code=lambda_.Code.from_asset("../lambdas/alert_iam_rotation"),
            handler="handler.handler",
            timeout=cdk.Duration.seconds(60),
            memory_size=128,
            environment=common_env,
            description="Alert security team when IAM keys exceed 90 days",
        )

        # Lambda 4: Remediate disabled CloudTrail
        self.remediate_cloudtrail = lambda_.Function(
            self,
            "RemediateCloudtrail",
            function_name="security-hub-remediate-cloudtrail",
            runtime=lambda_.Runtime.PYTHON_3_12,
            code=lambda_.Code.from_asset("../lambdas/remediate_cloudtrail"),
            handler="handler.handler",
            timeout=cdk.Duration.seconds(60),
            memory_size=128,
            environment=common_env,
            description="Re-enable CloudTrail if it is disabled",
        )

        # Lambda 5: Alert on missing root MFA
        self.alert_root_mfa = lambda_.Function(
            self,
            "AlertRootMfa",
            function_name="security-hub-alert-root-mfa",
            runtime=lambda_.Runtime.PYTHON_3_12,
            code=lambda_.Code.from_asset("../lambdas/alert_root_mfa"),
            handler="handler.handler",
            timeout=cdk.Duration.seconds(60),
            memory_size=128,
            environment=common_env,
            description="Alert security team when root account has no MFA",
        )

        # ----------------------------------------------------------------
        # STEP 4: CloudWatch Log Groups with retention
        # By default Lambda logs never expire — this costs money.
        # Set 30-day retention — enough for incident investigation.
        # ----------------------------------------------------------------
        all_functions = [
            self.remediate_s3,
            self.remediate_sg_ssh,
            self.alert_iam_rotation,
            self.remediate_cloudtrail,
            self.alert_root_mfa,
        ]

        for fn in all_functions:
            logs.LogGroup(
                self,
                f"{fn.node.id}-logs",
                log_group_name=f"/aws/lambda/{fn.function_name}",
                retention=logs.RetentionDays.ONE_MONTH,
                removal_policy=cdk.RemovalPolicy.DESTROY,
            )

        # ----------------------------------------------------------------
        # STEP 5: IAM Permissions — least privilege per function
        # Each Lambda only gets permission for the specific AWS actions
        # it needs. No Lambda has admin rights.
        # ----------------------------------------------------------------

        # S3 remediation: needs to block public access
        self.remediate_s3.add_to_role_policy(
            iam.PolicyStatement(
                sid="S3BlockPublicAccess",
                actions=["s3:PutBucketPublicAccessBlock"],
                resources=["arn:aws:s3:::*"],
            )
        )

        # S3 remediation: needs to update Security Hub findings
        self.remediate_s3.add_to_role_policy(
            iam.PolicyStatement(
                sid="SecurityHubUpdateFindings",
                actions=["securityhub:BatchUpdateFindings"],
                resources=["*"],
            )
        )

        # SSH remediation: needs to read and modify security groups
        self.remediate_sg_ssh.add_to_role_policy(
            iam.PolicyStatement(
                sid="EC2SecurityGroupRemediation",
                actions=[
                    "ec2:DescribeSecurityGroups",
                    "ec2:RevokeSecurityGroupIngress",
                ],
                resources=["*"],
            )
        )

        self.remediate_sg_ssh.add_to_role_policy(
            iam.PolicyStatement(
                sid="SecurityHubUpdateFindingsSsh",
                actions=["securityhub:BatchUpdateFindings"],
                resources=["*"],
            )
        )

        # IAM rotation alert: needs to publish to SNS + update findings
        self.alert_topic.grant_publish(self.alert_iam_rotation)
        self.alert_iam_rotation.add_to_role_policy(
            iam.PolicyStatement(
                sid="SecurityHubUpdateFindingsIam",
                actions=["securityhub:BatchUpdateFindings"],
                resources=["*"],
            )
        )

        # CloudTrail remediation: needs to start logging + verify S3
        self.remediate_cloudtrail.add_to_role_policy(
            iam.PolicyStatement(
                sid="CloudTrailRemediation",
                actions=[
                    "cloudtrail:GetTrail",
                    "cloudtrail:GetTrailStatus",
                    "cloudtrail:StartLogging",
                ],
                resources=["*"],
            )
        )

        self.remediate_cloudtrail.add_to_role_policy(
            iam.PolicyStatement(
                sid="S3BucketVerification",
                actions=["s3:HeadBucket"],
                resources=["arn:aws:s3:::*"],
            )
        )

        self.remediate_cloudtrail.add_to_role_policy(
            iam.PolicyStatement(
                sid="SecurityHubUpdateFindingsCloudtrail",
                actions=["securityhub:BatchUpdateFindings"],
                resources=["*"],
            )
        )

        # Root MFA alert: needs CloudTrail lookup + SNS + Security Hub
        self.alert_root_mfa.add_to_role_policy(
            iam.PolicyStatement(
                sid="CloudTrailLookup",
                actions=["cloudtrail:LookupEvents"],
                resources=["*"],
            )
        )

        self.alert_topic.grant_publish(self.alert_root_mfa)
        self.alert_root_mfa.add_to_role_policy(
            iam.PolicyStatement(
                sid="SecurityHubUpdateFindingsRoot",
                actions=["securityhub:BatchUpdateFindings"],
                resources=["*"],
            )
        )
