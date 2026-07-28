#!/usr/bin/env python3
"""
AWS Multi-Account Security Platform
Entry point for CDK application

Stack deployment order:
  1. OrganizationsStack  - must deploy first, from management account
  2. SecurityHubStack    - deploy to security account
  3. LambdaStack         - deploy to security account
  4. EventBridgeStack    - deploy to security account
  5. IdentityCenterStack - deploy to management account
"""
import aws_cdk as cdk
from stacks.organizations_stack import OrganizationsStack
from stacks.config_stack import ConfigStack
from stacks.security_hub_stack import SecurityHubStack
from stacks.lambda_stack import LambdaStack
from stacks.eventbridge_stack import EventBridgeStack
from stacks.identity_center_stack import IdentityCenterStack

app = cdk.App()

# Stacks will be added here as we build each phase
# Example:
# SecurityHubStack(app, "SecurityHubStack",
#     env=cdk.Environment(
#         account=app.node.try_get_context("security_account_id"),
#         region=app.node.try_get_context("aws_region")
#     )
# )

# Phase 1: Organizations structure
# Deploy from management account only
OrganizationsStack(
    app,
    "OrganizationsStack",
    env=cdk.Environment(
        account=app.node.try_get_context("management_account_id"),
        region=app.node.try_get_context("aws_region"),
    ),
    description="AWS Organizations structure - OUs and Service Control Policies",
)

# Phase 2: AWS Config — deploy to security account
ConfigStack(
    app,
    "ConfigStack",
    env=cdk.Environment(
        account=app.node.try_get_context("security_account_id"),
        region=app.node.try_get_context("aws_region"),
    ),
    description="AWS Config recorder, rules, and delivery channel",
)

# Phase 2: Security Hub — security account (aggregator)
SecurityHubStack(
    app,
    "SecurityHubStack",
    is_aggregator=True,
    env=cdk.Environment(
        account=app.node.try_get_context("security_account_id"),
        region=app.node.try_get_context("aws_region"),
    ),
    description="Security Hub with CIS and FSBP standards - aggregator account",
)

# Phase 3: Lambda auto-remediation functions
lambda_stack = LambdaStack(
    app,
    "LambdaStack",
    env=cdk.Environment(
        account=app.node.try_get_context("security_account_id"),
        region=app.node.try_get_context("aws_region"),
    ),
    description="Security Hub auto-remediation Lambda functions",
)

# Phase 3: EventBridge rules connecting Security Hub to Lambda
EventBridgeStack(
    app,
    "EventBridgeStack",
    remediate_s3=lambda_stack.remediate_s3,
    remediate_sg_ssh=lambda_stack.remediate_sg_ssh,
    alert_iam_rotation=lambda_stack.alert_iam_rotation,
    remediate_cloudtrail=lambda_stack.remediate_cloudtrail,
    alert_root_mfa=lambda_stack.alert_root_mfa,
    env=cdk.Environment(
        account=app.node.try_get_context("security_account_id"),
        region=app.node.try_get_context("aws_region"),
    ),
    description="EventBridge rules routing Security Hub findings to Lambda",
)

# Phase 4: IAM Identity Center permission sets
IdentityCenterStack(
    app,
    "IdentityCenterStack",
    env=cdk.Environment(
        account=app.node.try_get_context("management_account_id"),
        region=app.node.try_get_context("aws_region"),
    ),
    description="IAM Identity Center permission sets for role-based access",
)

app.synth()
