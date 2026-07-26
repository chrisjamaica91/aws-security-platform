"""
Phase 2: AWS Security Hub Stack
Enables Security Hub with CIS and FSBP security standards.
Configures cross-account aggregation in the security account.

Security Hub is the aggregation layer — it collects findings from:
  - AWS Config (compliance violations)
  - Amazon GuardDuty (threat detection)
  - Amazon Inspector (vulnerability scanning)
  - AWS IAM Access Analyzer
  - And more

All findings are scored by severity: CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL
"""

import aws_cdk as cdk
from aws_cdk import aws_securityhub as securityhub
from constructs import Construct


class SecurityHubStack(cdk.Stack):
    """
    Enables Security Hub with:
    - CIS AWS Foundations Benchmark v1.4.0 (government compliance standard)
    - AWS Foundational Security Best Practices (AWS's own best practices)
    - Cross-account finding aggregation (security account sees all accounts)
    - Auto-enable for new member accounts
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        is_aggregator: bool = False,
        **kwargs,
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # ----------------------------------------------------------------
        # STEP 1: Enable Security Hub
        # This activates Security Hub in the account and region.
        # AutoEnableControls=True means new security checks are enabled
        # automatically as AWS adds them — you don't have to manually opt in.
        # ----------------------------------------------------------------
        hub = securityhub.CfnHub(
            self,
            "SecurityHub",
            auto_enable_controls=True,
            enable_default_standards=False,  # We enable standards manually below
        )

        # ----------------------------------------------------------------
        # STEP 2: CIS AWS Foundations Benchmark v1.4.0
        # The Center for Internet Security (CIS) publishes security benchmarks
        # used by governments and regulated industries worldwide.
        # This standard checks 60+ controls across IAM, CloudTrail, networking.
        # Required for most government cloud environments including GDAC.
        # ----------------------------------------------------------------
        cis_standard = securityhub.CfnStandard(
            self,
            "CISFoundationsBenchmark",
            standards_arn=(f"arn:aws:securityhub:{self.region}::standards/" "cis-aws-foundations-benchmark/v/1.4.0"),
        )
        cis_standard.add_resource_dependency(hub)

        # ----------------------------------------------------------------
        # STEP 3: AWS Foundational Security Best Practices (FSBP)
        # AWS's own security best practices — 200+ controls covering
        # most AWS services. Complements CIS. Use both together.
        # ----------------------------------------------------------------
        fsbp_standard = securityhub.CfnStandard(
            self,
            "AWSFoundationalSecurityBestPractices",
            standards_arn=(
                f"arn:aws:securityhub:{self.region}::standards/" "aws-foundational-security-best-practices/v/1.0.0"
            ),
        )
        fsbp_standard.add_resource_dependency(hub)

        # ----------------------------------------------------------------
        # STEP 4: Finding Aggregator (Security Account Only)
        # The aggregator pulls findings from ALL member accounts into this
        # one security account. This is how a single team can monitor
        # the entire organization from one central dashboard.
        #
        # Only deploy this in the security account (is_aggregator=True).
        # Member accounts just need Security Hub enabled — not an aggregator.
        # ----------------------------------------------------------------
        if is_aggregator:
            aggregator = securityhub.CfnFindingAggregator(
                self,
                "FindingAggregator",
                region_linking_mode="ALL_REGIONS",
            )
            aggregator.add_resource_dependency(hub)

            cdk.CfnOutput(
                self,
                "AggregatorArn",
                value=aggregator.attr_finding_aggregator_arn,
                description="Security Hub Finding Aggregator ARN",
                export_name="SecurityHubAggregatorArn",
            )

        # ----------------------------------------------------------------
        # OUTPUTS
        # ----------------------------------------------------------------
        cdk.CfnOutput(
            self,
            "SecurityHubArn",
            value=hub.attr_arn,
            description="Security Hub ARN for this account",
            export_name=f"SecurityHubArn-{self.stack_name}",
        )
