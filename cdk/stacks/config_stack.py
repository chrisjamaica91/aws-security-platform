"""
Phase 2: AWS Config Stack
Enables AWS Config to continuously monitor resource compliance.
Deploy this stack to every account (dev, staging, prod, security).

AWS Config is the sensor layer — it detects when resources drift
from their expected configuration and reports findings to Security Hub.
"""

import aws_cdk as cdk
from aws_cdk import aws_config as config
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_iam as iam
from constructs import Construct


class ConfigStack(cdk.Stack):
    """
    Enables AWS Config with:
    - Configuration recorder (records all resource changes)
    - S3 delivery channel (stores configuration snapshots)
    - Managed rules for common security checks
    """

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ----------------------------------------------------------------
        # STEP 1: S3 Bucket for Config Snapshots
        # AWS Config stores a snapshot of all your resources here every 24h.
        # This gives you a historical record of how your infrastructure changed.
        # ----------------------------------------------------------------
        config_bucket = s3.Bucket(
            self,
            "ConfigBucket",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            versioned=True,
            removal_policy=cdk.RemovalPolicy.RETAIN,
        )

        # Allow Config service to write to this bucket
        config_bucket.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowConfigWrite",
                principals=[iam.ServicePrincipal("config.amazonaws.com")],
                actions=["s3:PutObject"],
                resources=[f"{config_bucket.bucket_arn}/AWSLogs/*/Config/*"],
                conditions={"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
            )
        )

        config_bucket.add_to_resource_policy(
            iam.PolicyStatement(
                sid="AllowConfigRead",
                principals=[iam.ServicePrincipal("config.amazonaws.com")],
                actions=["s3:GetBucketAcl"],
                resources=[config_bucket.bucket_arn],
            )
        )

        # ----------------------------------------------------------------
        # STEP 2: IAM Role for Config
        # AWS Config needs permission to read your resources in order to
        # record their configuration. This role grants that permission.
        # ----------------------------------------------------------------
        config_role = iam.Role(
            self,
            "ConfigRole",
            assumed_by=iam.ServicePrincipal("config.amazonaws.com"),
            managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name("service-role/AWS_ConfigRole")],
        )

        # ----------------------------------------------------------------
        # STEP 3: Configuration Recorder
        # This is what actually watches your AWS resources and records changes.
        # "ALL_SUPPORTED_RESOURCE_TYPES" means Config watches everything —
        # EC2 instances, S3 buckets, security groups, IAM roles, etc.
        # ----------------------------------------------------------------
        recorder = config.CfnConfigurationRecorder(
            self,
            "ConfigRecorder",
            name="default",
            role_arn=config_role.role_arn,
            recording_group=config.CfnConfigurationRecorder.RecordingGroupProperty(
                all_supported=True,
                include_global_resource_types=True,
            ),
        )

        # ----------------------------------------------------------------
        # STEP 4: Delivery Channel
        # Tells Config WHERE to send the recordings (our S3 bucket above).
        # Also configures how frequently to send snapshots.
        # ----------------------------------------------------------------
        delivery_channel = config.CfnDeliveryChannel(
            self,
            "ConfigDeliveryChannel",
            name="default",
            s3_bucket_name=config_bucket.bucket_name,
            config_snapshot_delivery_properties=config.CfnDeliveryChannel.ConfigSnapshotDeliveryPropertiesProperty(
                delivery_frequency="TwentyFour_Hours",
            ),
        )

        # Recorder must exist before delivery channel
        delivery_channel.add_resource_dependency(recorder)

        # ----------------------------------------------------------------
        # STEP 5: Managed Config Rules
        # These are pre-built rules AWS provides. Each rule checks a specific
        # security requirement. When a resource violates a rule, Config creates
        # a finding that Security Hub picks up.
        # ----------------------------------------------------------------

        # Rule: S3 buckets must block public access
        config.ManagedRule(
            self,
            "S3BucketPublicAccessRule",
            identifier=config.ManagedRuleIdentifiers.S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED,
            config_rule_name="s3-bucket-public-access-prohibited",
            description="Checks that S3 buckets block public access at the bucket level",
        )

        # Rule: EBS volumes must be encrypted
        config.ManagedRule(
            self,
            "EBSEncryptionRule",
            identifier=config.ManagedRuleIdentifiers.EC2_EBS_ENCRYPTION_BY_DEFAULT,
            config_rule_name="ec2-ebs-encryption-by-default",
            description="Checks that EBS encryption is enabled by default",
        )

        # Rule: Root account must have MFA enabled
        config.ManagedRule(
            self,
            "RootMFARule",
            identifier=config.ManagedRuleIdentifiers.ROOT_ACCOUNT_MFA_ENABLED,
            config_rule_name="root-account-mfa-enabled",
            description="Checks that the root account has MFA enabled",
        )

        # Rule: IAM access keys must be rotated within 90 days
        config.ManagedRule(
            self,
            "IAMAccessKeyRotationRule",
            identifier=config.ManagedRuleIdentifiers.ACCESS_KEYS_ROTATED,
            config_rule_name="access-keys-rotated",
            description="Checks that IAM access keys are rotated within 90 days",
            input_parameters={"maxAccessKeyAge": "90"},
        )

        # Rule: Security groups must not allow unrestricted SSH
        # Using CfnConfigRule directly because INCOMING_SSH_DISABLED
        # is not in CDK's ManagedRuleIdentifiers enum
        config.CfnConfigRule(
            self,
            "RestrictedSSHRule",
            config_rule_name="restricted-ssh",
            description="Checks that security groups do not allow unrestricted SSH access",
            source=config.CfnConfigRule.SourceProperty(
                owner="AWS",
                source_identifier="INCOMING_SSH_DISABLED",
            ),
        )

        # ----------------------------------------------------------------
        # OUTPUTS: Export values for reference in other stacks
        # ----------------------------------------------------------------
        cdk.CfnOutput(
            self,
            "ConfigBucketName",
            value=config_bucket.bucket_name,
            description="S3 bucket storing AWS Config snapshots",
            export_name=f"ConfigBucketName-{self.stack_name}",
        )
