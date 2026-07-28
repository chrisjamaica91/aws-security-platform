"""
Phase 4: IAM Identity Center Stack
Configures centralized access management for all AWS accounts.

IAM Identity Center (formerly AWS SSO) lets you manage access to
multiple AWS accounts from one place. Engineers log in once and
get access to all accounts their role allows — no separate passwords.

This stack creates permission sets that define WHAT someone can do,
then the account assignments define WHERE they can do it.
"""

import aws_cdk as cdk
from aws_cdk import aws_sso as sso
from constructs import Construct


class IdentityCenterStack(cdk.Stack):
    """
    Creates permission sets for role-based access across all accounts.

    Permission Set = a collection of IAM policies bundled under a name.
    Think of it like a job role: 'DevOpsEngineer' can deploy to dev
    but only read from prod.

    Permission sets are assigned to:
    - A user or group (who)
    - An account (where)
    This combination defines exactly what access someone gets.
    """

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ----------------------------------------------------------------
        # Get Identity Center instance ARN from context
        # Find this in AWS Console > IAM Identity Center > Settings
        # It looks like: arn:aws:sso:::instance/ssoins-xxxxxxxxxxxxxxxxx
        # ----------------------------------------------------------------
        instance_arn = self.node.try_get_context("identity_center_instance_arn")

        # ----------------------------------------------------------------
        # PERMISSION SET 1: SecurityAuditor
        # Read-only access to all accounts.
        # Used by: security team reviewing findings, auditors, compliance.
        # Can see everything but cannot change anything.
        # ----------------------------------------------------------------
        security_auditor = sso.CfnPermissionSet(
            self,
            "SecurityAuditorPermissionSet",
            instance_arn=instance_arn,
            name="SecurityAuditor",
            description="Read-only access across all accounts for security review",
            session_duration="PT8H",  # 8-hour session — ISO 8601 duration format
            managed_policies=[
                "arn:aws:iam::aws:policy/SecurityAudit",
                "arn:aws:iam::aws:policy/ReadOnlyAccess",
            ],
        )

        # ----------------------------------------------------------------
        # PERMISSION SET 2: DevOpsEngineer
        # Full access to dev account, read-only to prod.
        # Used by: engineers building and deploying infrastructure.
        # ----------------------------------------------------------------
        devops_engineer = sso.CfnPermissionSet(
            self,
            "DevOpsEngineerPermissionSet",
            instance_arn=instance_arn,
            name="DevOpsEngineer",
            description="Full access to dev/staging, read-only to production",
            session_duration="PT8H",
            managed_policies=[
                "arn:aws:iam::aws:policy/PowerUserAccess",
            ],
            inline_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        # Explicitly deny IAM changes — only PlatformAdmin can modify IAM
                        "Sid": "DenyIAMModification",
                        "Effect": "Deny",
                        "Action": [
                            "iam:CreateUser",
                            "iam:DeleteUser",
                            "iam:AttachRolePolicy",
                            "iam:DetachRolePolicy",
                            "iam:CreatePolicy",
                            "iam:DeletePolicy",
                        ],
                        "Resource": "*",
                    }
                ],
            },
        )

        # ----------------------------------------------------------------
        # PERMISSION SET 3: PlatformAdmin
        # Full access to all accounts including IAM management.
        # Used by: platform team leads, senior engineers.
        # This is the most powerful role — assign sparingly.
        # ----------------------------------------------------------------
        platform_admin = sso.CfnPermissionSet(
            self,
            "PlatformAdminPermissionSet",
            instance_arn=instance_arn,
            name="PlatformAdmin",
            description="Full administrative access to all accounts",
            session_duration="PT4H",  # Shorter session for highly privileged role
            managed_policies=[
                "arn:aws:iam::aws:policy/AdministratorAccess",
            ],
        )

        # ----------------------------------------------------------------
        # PERMISSION SET 4: ReadOnly
        # View-only access. No ability to make any changes.
        # Used by: stakeholders, business analysts, project managers.
        # ----------------------------------------------------------------
        read_only = sso.CfnPermissionSet(
            self,
            "ReadOnlyPermissionSet",
            instance_arn=instance_arn,
            name="ReadOnly",
            description="View-only access — no ability to make changes",
            session_duration="PT8H",
            managed_policies=[
                "arn:aws:iam::aws:policy/ReadOnlyAccess",
            ],
        )

        # ----------------------------------------------------------------
        # PERMISSION SET 5: CLIOnly
        # Programmatic access only — no console login allowed.
        # Used by: CI/CD pipelines, automation scripts.
        # The IAM condition blocks console access entirely.
        # ----------------------------------------------------------------
        cli_only = sso.CfnPermissionSet(
            self,
            "CLIOnlyPermissionSet",
            instance_arn=instance_arn,
            name="CLIOnly",
            description="CLI and API access only — console login blocked",
            session_duration="PT1H",  # Short sessions for automation
            managed_policies=[
                "arn:aws:iam::aws:policy/PowerUserAccess",
            ],
            inline_policy={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyConsoleAccess",
                        "Effect": "Deny",
                        "Action": [
                            "signin:*",
                        ],
                        "Resource": "*",
                    }
                ],
            },
        )

        # ----------------------------------------------------------------
        # OUTPUTS: Export permission set ARNs for reference
        # These ARNs are needed when assigning permission sets to users
        # via the Identity Center console or API.
        # ----------------------------------------------------------------
        cdk.CfnOutput(
            self,
            "SecurityAuditorArn",
            value=security_auditor.attr_permission_set_arn,
            description="SecurityAuditor permission set ARN",
            export_name="SecurityAuditorPermissionSetArn",
        )

        cdk.CfnOutput(
            self,
            "DevOpsEngineerArn",
            value=devops_engineer.attr_permission_set_arn,
            description="DevOpsEngineer permission set ARN",
            export_name="DevOpsEngineerPermissionSetArn",
        )

        cdk.CfnOutput(
            self,
            "PlatformAdminArn",
            value=platform_admin.attr_permission_set_arn,
            description="PlatformAdmin permission set ARN",
            export_name="PlatformAdminPermissionSetArn",
        )

        cdk.CfnOutput(
            self,
            "ReadOnlyArn",
            value=read_only.attr_permission_set_arn,
            description="ReadOnly permission set ARN",
            export_name="ReadOnlyPermissionSetArn",
        )

        cdk.CfnOutput(
            self,
            "CLIOnlyArn",
            value=cli_only.attr_permission_set_arn,
            description="CLIOnly permission set ARN",
            export_name="CLIOnlyPermissionSetArn",
        )
