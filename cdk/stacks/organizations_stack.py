"""
Phase 1: AWS Organizations Stack
Builds the multi-account organizational structure with OUs and SCPs.

This stack must be deployed from the Management Account.
It creates the organizational hierarchy and attaches Service Control Policies.
"""

import aws_cdk as cdk
from aws_cdk import aws_organizations as organizations
from constructs import Construct


class OrganizationsStack(cdk.Stack):
    """
    Creates the AWS Organizations structure:
    - Organizational Units (OUs) for grouping accounts by function
    - Service Control Policies (SCPs) as preventive guardrails
    - Policy attachments to enforce controls at the OU level

    Deploy this stack ONCE from the Management Account only.
    """

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ----------------------------------------------------------------
        # STEP 1: Get the Organization Root ID from context
        # The root is automatically created when you enable Organizations.
        # Find it in AWS Console > Organizations > Root
        # ----------------------------------------------------------------
        org_root_id = self.node.try_get_context("org_root_id")

        # ----------------------------------------------------------------
        # STEP 2: Create Organizational Units (OUs)
        # OUs are like folders that group AWS accounts together.
        # SCPs applied to an OU affect ALL accounts inside it.
        # ----------------------------------------------------------------

        # Security OU - contains the security monitoring account
        security_ou = organizations.CfnOrganizationalUnit(
            self,
            "SecurityOU",
            name="Security",
            parent_id=org_root_id,
        )

        # Infrastructure OU - contains dev/staging accounts
        infrastructure_ou = organizations.CfnOrganizationalUnit(
            self,
            "InfrastructureOU",
            name="Infrastructure",
            parent_id=org_root_id,
        )

        # Workloads OU - contains production accounts
        workloads_ou = organizations.CfnOrganizationalUnit(
            self,
            "WorkloadsOU",
            name="Workloads",
            parent_id=org_root_id,
        )

        # ----------------------------------------------------------------
        # STEP 3: Create Service Control Policies (SCPs)
        # SCPs are JSON permission boundaries applied at the OU level.
        # They CANNOT grant permissions - they can only RESTRICT them.
        # Even the account's own admin cannot override an SCP.
        # ----------------------------------------------------------------

        # SCP 1: Deny disabling CloudTrail
        # CloudTrail logs every API call - disabling it hides attacker activity.
        # This SCP makes CloudTrail tamper-proof across all accounts.
        organizations.CfnPolicy(
            self,
            "DenyCloudTrailDisable",
            name="DenyCloudTrailDisable",
            description="Prevents any principal from disabling or deleting CloudTrail",
            type="SERVICE_CONTROL_POLICY",
            content={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyCloudTrailDisable",
                        "Effect": "Deny",
                        "Action": [
                            "cloudtrail:StopLogging",
                            "cloudtrail:DeleteTrail",
                            "cloudtrail:UpdateTrail",
                        ],
                        "Resource": "*",
                        "Condition": {
                            "ArnNotLike": {
                                # Allow the break-glass emergency admin role
                                "aws:PrincipalArn": ["arn:aws:iam::*:role/BreakGlassAdmin"]
                            }
                        },
                    }
                ],
            },
            target_ids=[org_root_id],
        )

        # SCP 2: Deny creating resources outside approved regions
        # GDAC requirement: all data must stay within the continental US.
        # This prevents accidental deployment to foreign regions.
        organizations.CfnPolicy(
            self,
            "DenyNonApprovedRegions",
            name="DenyNonApprovedRegions",
            description="Restricts resource creation to approved US regions only",
            type="SERVICE_CONTROL_POLICY",
            content={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyNonApprovedRegions",
                        "Effect": "Deny",
                        "NotAction": [
                            # These services are global and must be excluded
                            "iam:*",
                            "organizations:*",
                            "sts:*",
                            "cloudfront:*",
                            "route53:*",
                            "support:*",
                            "trustedadvisor:*",
                        ],
                        "Resource": "*",
                        "Condition": {
                            "StringNotEquals": {
                                "aws:RequestedRegion": [
                                    "us-east-1",
                                    "us-east-2",
                                    "us-west-1",
                                    "us-west-2",
                                ]
                            }
                        },
                    }
                ],
            },
            target_ids=[workloads_ou.ref],
        )

        # SCP 3: Deny root user access for all accounts except break-glass
        # Root user has unlimited power and bypasses all IAM policies.
        # Block it entirely - engineers should only use IAM roles.
        organizations.CfnPolicy(
            self,
            "DenyRootAccess",
            name="DenyRootAccess",
            description="Prevents root user from performing any actions",
            type="SERVICE_CONTROL_POLICY",
            content={
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyRootAccess",
                        "Effect": "Deny",
                        "Action": "*",
                        "Resource": "*",
                        "Condition": {"StringLike": {"aws:PrincipalArn": ["arn:aws:iam::*:root"]}},
                    }
                ],
            },
            target_ids=[org_root_id],
        )

        # ----------------------------------------------------------------
        # STEP 4: CloudFormation Outputs
        # Outputs make it easy to reference these values in other stacks
        # and see them after deployment in the CloudFormation console.
        # ----------------------------------------------------------------
        cdk.CfnOutput(
            self,
            "SecurityOUId",
            value=security_ou.ref,
            description="Security Organizational Unit ID",
            export_name="SecurityOUId",
        )

        cdk.CfnOutput(
            self,
            "InfrastructureOUId",
            value=infrastructure_ou.ref,
            description="Infrastructure Organizational Unit ID",
            export_name="InfrastructureOUId",
        )

        cdk.CfnOutput(
            self,
            "WorkloadsOUId",
            value=workloads_ou.ref,
            description="Workloads Organizational Unit ID",
            export_name="WorkloadsOUId",
        )
