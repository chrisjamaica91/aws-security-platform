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

app.synth()
