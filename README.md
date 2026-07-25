# AWS Multi-Account Security & Operations Platform

> **Portfolio Project** — Demonstrates senior/principal-level AWS infrastructure skills aligned with
> enterprise cloud operations engagements (e.g., State of Georgia GDAC-type environments).
>
> **Target Role:** AWS Infrastructure Consultant — Cloud Operations & Platform Engineering
> **Rate Target:** $110–$120/hr C2C (see negotiation section at bottom)

---

## 🎯 What This Project Builds

A production-grade, multi-account AWS security and operations platform that mirrors what
enterprise clients (state governments, financial institutions, large enterprises) actually run.

**In plain English:** Imagine a company with 4 AWS accounts — one for development, one for
staging, one for production, and one dedicated entirely to security monitoring. This project
builds the infrastructure that connects all four, automatically detects and fixes security
problems, enforces governance rules, and deploys everything using code rather than clicking
around in the AWS console.

---

## 🧠 Concept Glossary — Plain English Explanations

Before diving into the project, here is every key concept explained simply.

### AWS Organizations

**What it is:** A way to manage multiple AWS accounts as a family. One "management" account
sits at the top and can apply rules (called SCPs) to all the child accounts below it.

**Why it matters:** Large organizations don't run everything in one AWS account — that's a
security risk. They use separate accounts for dev, staging, production, and security tools.
Organizations ties them all together with central governance.

**Real-world analogy:** Like a parent company owning multiple subsidiary companies, with the
parent able to set rules that all subsidiaries must follow.

### AWS Security Hub

**What it is:** A centralized dashboard that collects security findings from across your AWS
environment. It ingests results from AWS Config, GuardDuty, Inspector, and other services and
scores them by severity.

**Why it matters:** Instead of logging into each service separately to check for security
issues, Security Hub gives you one place to see everything. It can also aggregate findings
from multiple AWS accounts into one view.

**Real-world analogy:** Like a security operations center (SOC) that receives alerts from
every alarm system in the building and displays them on a single screen.

### AWS Config

**What it is:** A service that continuously monitors your AWS resources and checks them
against rules. For example: "Are all S3 buckets encrypted?" or "Do all security groups block
port 22 from the internet?"

**Why it matters:** AWS Config is the detection layer — it identifies when something is
misconfigured. Security Hub then aggregates these findings.

**Real-world analogy:** Like a building inspector who walks through every room constantly and
logs any code violations they find.

### Lambda + EventBridge (Auto-Remediation)

**What Lambda is:** A function that runs code in response to an event — no server needed.
You write a Python function, upload it, and it runs when triggered.

**What EventBridge is:** A rules engine that watches for events in your AWS account and
triggers actions based on those events. It's like "if this happens, do that."

**Together — Auto-Remediation:** When Security Hub creates a finding (e.g., "S3 bucket is
publicly accessible"), EventBridge detects that event and triggers a Lambda function that
automatically fixes the problem (makes the bucket private).

**Real-world analogy:** Like a smart thermostat — instead of you manually adjusting the
temperature when it gets too hot, the thermostat automatically triggers the AC. Here,
instead of you manually fixing security issues, the system fixes them automatically.

### Pre-Commit Hooks

**What they are:** Automated checks that run on your local machine every time you try to
commit code to Git. If the checks fail, the commit is blocked.

**Common checks:**

- Trailing whitespace in files
- Large files accidentally committed
- Python code formatting (Black, Flake8)
- Secrets accidentally included in code (detect-secrets)
- Terraform formatting (terraform fmt)

**Why they matter:** Catches problems before they ever reach the repository — before CI/CD
even runs. Saves time and enforces consistency across all developers.

**Real-world analogy:** Like spell-check in Word — it catches errors before you send the
document, not after.

### Conventional Commits + Semantic Versioning

**Conventional Commits:** A formatting standard for Git commit messages. Instead of writing
"fixed stuff" as your commit message, you write:

```
fix(security-hub): resolve false positive suppression for S3 findings
feat(lambda): add auto-remediation for open security groups
chore(deps): update boto3 to 1.34.0
```

**Why this matters:** When commit messages follow a standard pattern, tools can automatically
generate changelogs and determine version numbers.

**Semantic Versioning:** A version numbering standard: `MAJOR.MINOR.PATCH`

- `PATCH` (1.0.1): bug fix — triggered by `fix:` commits
- `MINOR` (1.1.0): new feature, backwards compatible — triggered by `feat:` commits
- `MAJOR` (2.0.0): breaking change — triggered by `feat!:` or `BREAKING CHANGE` in commit

**The combination:** Conventional commits → semantic-release tool reads commit history →
automatically bumps version number → auto-generates CHANGELOG.md.

**Real-world analogy:** Like a factory production log. Every action is recorded in a
standard format. At the end of the week, the system automatically generates the production
report without anyone having to write it manually.

### AWS CDK (Cloud Development Kit)

**What it is:** A framework that lets you write AWS infrastructure in Python (or other
languages) instead of writing raw CloudFormation YAML. CDK converts your Python code into
CloudFormation templates and deploys them.

**Why it matters:** Writing infrastructure in Python is faster, more readable, and more
maintainable than YAML. You also get IDE autocomplete, type checking, and the ability to
use loops and functions.

**For this engagement specifically:** The job description says you won't build CDK from
scratch — you'll deploy and modify existing stacks. That means reading CDK Python code,
understanding constructs, running `cdk deploy`, and troubleshooting stack drift and failures.

### AWS IAM Identity Center (SSO)

**What it is:** A centralized identity management service that lets you manage access to
multiple AWS accounts from one place. Instead of creating IAM users in every account, you
create permission sets in Identity Center and assign them to users.

**Why it matters:** In a multi-account environment, managing IAM users separately in each
account is unmanageable. Identity Center gives you one control plane for all access.

**Real-world analogy:** Like a master keycard system in a building — instead of giving each
employee a separate key for every door, you give them one card and centrally control which
doors they can open.

### Service Control Policies (SCPs)

**What they are:** Organization-level rules that set the maximum permissions any account
in the organization can have. Even if an IAM admin in an account tries to grant full access,
SCPs can prevent it.

**Example:** An SCP that prevents any account from disabling CloudTrail logging — even the
account's own administrators cannot turn off audit logging.

**Real-world analogy:** Like a corporate policy that says "no employee can expense more than
$500 without manager approval" — even if a manager wanted to approve it, the policy prevents
it.

---

## 🏗️ Architecture Overview

```mermaid
graph TB
    subgraph "AWS Organizations"
        MGMT[Management Account<br/>SCPs + Organizations]
        SEC[Security Account<br/>Security Hub Aggregator<br/>CloudWatch Central]
        DEV[Dev Account]
        STAGING[Staging Account]
        PROD[Production Account]
    end

    subgraph "Security Hub Auto-Remediation"
        SH[Security Hub Finding]
        EB[EventBridge Rule]
        LM[Lambda Function<br/>Python]
        FIX[Auto-Remediation<br/>e.g. block public S3]
    end

    subgraph "CI/CD Pipeline"
        GH[GitHub Repository]
        PC[Pre-Commit Hooks]
        GA[GitHub Actions]
        CDK[CDK Deploy]
    end

    MGMT --> DEV
    MGMT --> STAGING
    MGMT --> PROD
    MGMT --> SEC

    DEV --> SEC
    STAGING --> SEC
    PROD --> SEC

    SH --> EB --> LM --> FIX

    GH --> PC
    GH --> GA --> CDK
    CDK --> DEV
    CDK --> STAGING
    CDK --> PROD
```

---

## 📋 Phase-by-Phase Build Plan

### Phase 1 — AWS Organizations & Multi-Account Structure

**What you're building:** The account hierarchy and governance layer.

**Concepts covered:**

- AWS Organizations — management account, OUs (Organizational Units), member accounts
- Service Control Policies (SCPs) — preventive guardrails
- Account vending — how to structure dev/staging/prod/security accounts
- Cross-account IAM roles — how to access one account from another

**What to build:**

1. Create AWS Organizations structure with 4 accounts (use AWS free tier — organizations itself is free)
2. Create Organizational Units: `Infrastructure`, `Security`, `Workloads`
3. Write and attach SCPs:
   - Deny disable of CloudTrail
   - Deny creation of internet-facing resources outside approved regions
   - Deny IAM root user access except management account
4. Set up cross-account IAM roles so the security account can read from all other accounts

**Key commands you'll learn:**

```bash
aws organizations create-organization
aws organizations create-account
aws organizations create-policy --type SERVICE_CONTROL_POLICY
aws sts assume-role --role-arn arn:aws:iam::ACCOUNT_ID:role/CrossAccountRole
```

**Files you'll create:**

- `cdk/stacks/organizations_stack.py` — CDK Python stack for Organizations
- `cdk/stacks/scp_stack.py` — SCPs as code
- `scripts/assume_role.sh` — Bash helper for cross-account access

---

### Phase 2 — AWS Config + Security Hub (Detection Layer)

**What you're building:** The eyes and ears of your security posture.

**Concepts covered:**

- AWS Config — managed rules, custom rules, conformance packs
- Security Hub — enabling standards (CIS AWS Foundations, AWS Foundational Security)
- Security Hub aggregation — centralizing findings from all accounts into the security account
- Finding workflow — understanding ACTIVE, SUPPRESSED, RESOLVED states
- Suppression rules — how to suppress false positives correctly

**What to build:**

1. Enable AWS Config in all 4 accounts via CDK
2. Enable Security Hub in all 4 accounts
3. Configure Security Hub aggregator in the security account
4. Enable CIS AWS Foundations Benchmark v1.4.0 standard
5. Enable AWS Foundational Security Best Practices standard
6. Write suppression rules for known false positives
7. Create a CloudWatch dashboard showing finding counts by severity

**Key skills demonstrated:**

- Reading Security Hub findings (understand ASFF — Amazon Security Finding Format)
- Triaging HIGH vs CRITICAL findings
- Writing suppression logic
- Cross-account aggregation configuration

**Files you'll create:**

- `cdk/stacks/security_hub_stack.py`
- `cdk/stacks/config_stack.py`
- `scripts/suppress_findings.py` — Python script to bulk-suppress false positives

---

### Phase 3 — Lambda + EventBridge Auto-Remediation

**What you're building:** Automated security fixes that trigger when findings are detected.

**Concepts covered:**

- EventBridge rules — event patterns, targets
- Lambda deployment via CDK — packaging Python code, environment variables, IAM execution roles
- Lambda layers — shared dependencies
- CloudWatch Logs — Lambda log groups, log retention
- Boto3 — AWS SDK for Python (how Lambda calls other AWS services)
- Dead letter queues (DLQ) — what happens when a Lambda fails

**What to build (5 remediations):**

| Finding                                 | EventBridge Trigger                | Lambda Action                 |
| --------------------------------------- | ---------------------------------- | ----------------------------- |
| S3 bucket is public                     | Security Hub finding: S3.2         | Block public access on bucket |
| Security group has 0.0.0.0/0 on port 22 | Security Hub finding: EC2.19       | Revoke the offending rule     |
| IAM access key not rotated              | Security Hub finding: IAM.3        | Send Slack/email alert        |
| CloudTrail is disabled                  | Security Hub finding: CloudTrail.1 | Re-enable CloudTrail          |
| Root account has no MFA                 | Security Hub finding: IAM.9        | Send urgent SNS alert         |

**Files you'll create:**

- `lambdas/remediate_s3_public/handler.py`
- `lambdas/remediate_sg_ssh/handler.py`
- `lambdas/alert_iam_rotation/handler.py`
- `lambdas/remediate_cloudtrail/handler.py`
- `lambdas/alert_root_mfa/handler.py`
- `cdk/stacks/lambda_stack.py`
- `cdk/stacks/eventbridge_stack.py`

**Key code pattern (every Lambda follows this structure):**

```python
import boto3
import json

def handler(event, context):
    # 1. Parse the Security Hub finding from the event
    finding = event['detail']['findings'][0]
    resource = finding['Resources'][0]

    # 2. Extract the resource ARN/ID
    bucket_name = resource['Id'].split(':::')[1]

    # 3. Call the AWS API to fix it
    s3 = boto3.client('s3')
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            'BlockPublicAcls': True,
            'IgnorePublicAcls': True,
            'BlockPublicPolicy': True,
            'RestrictPublicBuckets': True
        }
    )

    # 4. Update the Security Hub finding to RESOLVED
    securityhub = boto3.client('securityhub')
    securityhub.batch_update_findings(
        FindingIdentifiers=[{
            'Id': finding['Id'],
            'ProductArn': finding['ProductArn']
        }],
        Workflow={'Status': 'RESOLVED'},
        Note={'Text': 'Auto-remediated by Lambda', 'UpdatedBy': 'auto-remediation'}
    )
```

---

### Phase 4 — IAM Identity Center & Cross-Account Access

**What you're building:** A centralized identity layer so one login gives access to all accounts.

**Concepts covered:**

- IAM Identity Center (SSO) setup
- Permission sets — what they are and how to create them
- Account assignments — assigning permission sets to users/groups per account
- CLI access profiles — how to configure AWS CLI for multi-account work
- Least-privilege principle — granting only what's needed

**Permission sets to create:**

| Permission Set    | What It Can Do                      | Assigned To            |
| ----------------- | ----------------------------------- | ---------------------- |
| `SecurityAuditor` | Read-only across all accounts       | Security engineers     |
| `DevOpsEngineer`  | Full access to dev, read to staging | Engineers              |
| `PlatformAdmin`   | Full access to all accounts         | Platform team only     |
| `ReadOnly`        | View resources, no changes          | Auditors, stakeholders |
| `CLIOnly`         | CLI access only, no console         | Automation accounts    |

**Files you'll create:**

- `cdk/stacks/identity_center_stack.py`
- `scripts/configure_cli_profiles.sh` — sets up `~/.aws/config` for multi-account CLI use

---

### Phase 5 — CDK Python Deployment Pipeline

**What you're building:** Infrastructure as code that deploys everything above.

**Concepts covered:**

- CDK app structure — `app.py`, stacks, constructs
- CDK environments — deploying to specific accounts and regions
- CDK context — environment-specific configuration
- CDK bootstrapping — what `cdk bootstrap` does and why
- CDK deploy flags — `--require-approval`, `--context`, `--profile`
- Stack outputs — how to reference values across stacks
- CloudFormation drift detection — finding manual changes

**CDK app structure:**

```python
# cdk/app.py
import aws_cdk as cdk
from stacks.organizations_stack import OrganizationsStack
from stacks.security_hub_stack import SecurityHubStack
from stacks.lambda_stack import LambdaStack
from stacks.eventbridge_stack import EventBridgeStack

app = cdk.App()

# Deploy to security account
SecurityHubStack(app, "SecurityHubStack",
    env=cdk.Environment(
        account=app.node.try_get_context("security_account_id"),
        region="us-east-1"
    )
)

# Deploy Lambda remediations
LambdaStack(app, "LambdaStack",
    env=cdk.Environment(
        account=app.node.try_get_context("security_account_id"),
        region="us-east-1"
    )
)

app.synth()
```

**Key CDK commands to master:**

```bash
cdk ls                        # list all stacks
cdk diff                      # show what will change before deploying
cdk deploy --profile security # deploy to security account
cdk deploy --all              # deploy all stacks
cdk destroy                   # tear down (use carefully)
cdk doctor                    # check CDK installation
```

---

### Phase 6 — Pre-Commit Hooks

**What you're building:** Automated quality gates that run before every commit.

**Setup — `.pre-commit-config.yaml`:**

```yaml
repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v4.5.0
    hooks:
      - id: trailing-whitespace
      - id: end-of-file-fixer
      - id: check-yaml
      - id: check-json
      - id: detect-private-key
      - id: no-commit-to-branch
        args: ["--branch", "main", "--branch", "prod"]

  - repo: https://github.com/psf/black
    rev: 24.1.0
    hooks:
      - id: black
        language_version: python3.11

  - repo: https://github.com/pycqa/flake8
    rev: 7.0.0
    hooks:
      - id: flake8
        args: ["--max-line-length=120"]

  - repo: https://github.com/Yelp/detect-secrets
    rev: v1.4.0
    hooks:
      - id: detect-secrets
        args: ["--baseline", ".secrets.baseline"]

  - repo: https://github.com/commitizen-tools/commitizen
    rev: v3.13.0
    hooks:
      - id: commitizen
        stages: [commit-msg]
```

**Installation:**

```bash
pip install pre-commit
pre-commit install              # installs git hooks
pre-commit install --hook-type commit-msg  # validates commit message format
pre-commit run --all-files      # run manually on all files
```

**What each hook does:**

- `trailing-whitespace` — removes invisible trailing spaces
- `detect-private-key` — blocks committing AWS keys, SSH keys, tokens
- `no-commit-to-branch` — prevents direct commits to main/prod (must use PRs)
- `black` — auto-formats Python code consistently
- `flake8` — checks Python style rules
- `detect-secrets` — scans for hardcoded secrets
- `commitizen` — validates commit messages follow conventional commits format

---

### Phase 7 — Conventional Commits + Semantic Versioning

**What you're building:** A system that auto-generates version numbers and changelogs.

**Commit message format:**

```
<type>(<scope>): <short description>

[optional body]

[optional footer]
```

**Types:**
| Type | When to Use | Version Bump |
|---|---|---|
| `feat` | New feature | MINOR (1.1.0) |
| `fix` | Bug fix | PATCH (1.0.1) |
| `chore` | Maintenance, deps | No bump |
| `docs` | Documentation only | No bump |
| `refactor` | Code restructure, no feature | No bump |
| `test` | Adding tests | No bump |
| `ci` | CI/CD changes | No bump |
| `feat!` | Breaking change | MAJOR (2.0.0) |

**Real examples for this project:**

```
feat(security-hub): add cross-account aggregation for dev and staging accounts
fix(lambda): resolve S3 remediation failing on buckets with replication enabled
chore(deps): upgrade aws-cdk-lib to 2.120.0
docs(readme): add architecture diagram for EventBridge flow
ci(github-actions): add CDK diff check on pull requests
feat!: migrate from boto3 direct calls to CDK custom resources
```

**Setup — `commitizen` config in `pyproject.toml`:**

```toml
[tool.commitizen]
name = "cz_conventional_commits"
tag_format = "v$version"
version_scheme = "semver"
version_files = [
    "pyproject.toml:version"
]
update_changelog_on_bump = true
```

**Commands:**

```bash
cz commit                # interactive commit with conventional format
cz bump                  # auto-bump version based on commit history
cz changelog             # auto-generate CHANGELOG.md
```

---

### Phase 8 — GitHub Actions CI/CD Pipeline

**What you're building:** Automated deployment pipelines that run on every PR and merge.

**Workflow 1 — PR Checks (`.github/workflows/pr-checks.yml`):**

```yaml
name: PR Checks
on:
  pull_request:
    branches: [main]

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: "3.11"

      - name: Install dependencies
        run: pip install -r cdk/requirements.txt

      - name: Run pre-commit checks
        run: pre-commit run --all-files

      - name: CDK synth (validate templates)
        run: |
          cd cdk
          cdk synth --all
        env:
          AWS_DEFAULT_REGION: us-east-1

      - name: CDK diff (show what will change)
        run: |
          cd cdk
          cdk diff --all
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
```

**Workflow 2 — Deploy to Dev (`.github/workflows/deploy-dev.yml`):**

```yaml
name: Deploy to Dev
on:
  push:
    branches: [main]

jobs:
  deploy-dev:
    runs-on: ubuntu-latest
    environment: dev
    steps:
      - uses: actions/checkout@v4

      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::DEV_ACCOUNT_ID:role/GitHubActionsRole
          aws-region: us-east-1

      - name: Deploy CDK stacks
        run: |
          cd cdk
          cdk deploy --all --require-approval never

      - name: Run smoke tests
        run: python scripts/smoke_test.py --env dev
```

**Secrets management in GitHub Actions:**

- Store AWS credentials as GitHub repository secrets (never in code)
- Use OIDC (OpenID Connect) for keyless authentication — best practice
- Environment-specific secrets scoped to `dev`, `staging`, `prod` environments

---

## 🛡️ Security Best Practices Implemented

This project follows enterprise security standards:

| Practice                 | Implementation                                       |
| ------------------------ | ---------------------------------------------------- |
| No hardcoded credentials | detect-secrets pre-commit hook + GitHub OIDC         |
| Least-privilege IAM      | Separate permission sets per role                    |
| SCPs as guardrails       | Organizations-level preventive controls              |
| Audit trail              | CloudTrail enabled in all accounts, protected by SCP |
| Automated remediation    | Lambda fixes critical findings within minutes        |
| Branch protection        | No direct commits to main, require PRs               |
| Dependency scanning      | Snyk or Dependabot in GitHub Actions                 |
| Secret scanning          | detect-secrets + GitHub secret scanning              |

---

## 🛠️ Skills Matrix — Job Description Coverage

| Job Requirement                 | Phase Covered         | Depth           |
| ------------------------------- | --------------------- | --------------- |
| Multi-account AWS Organizations | Phase 1               | ⭐⭐⭐ Senior   |
| SCPs                            | Phase 1               | ⭐⭐⭐ Senior   |
| AWS Config + Security Hub       | Phase 2               | ⭐⭐⭐ Senior   |
| Lambda deployment + monitoring  | Phase 3               | ⭐⭐⭐ Senior   |
| EventBridge rules               | Phase 3               | ⭐⭐⭐ Senior   |
| AWS CDK Python                  | Phase 5               | ⭐⭐⭐ Senior   |
| Pre-commit hooks                | Phase 6               | ⭐⭐⭐ Senior   |
| Conventional commits            | Phase 7               | ⭐⭐⭐ Senior   |
| GitHub Actions                  | Phase 8               | ⭐⭐⭐ Senior   |
| IAM Identity Center / SSO       | Phase 4               | ⭐⭐⭐ Senior   |
| Cross-account IAM roles         | Phase 1 + 4           | ⭐⭐⭐ Senior   |
| CloudWatch dashboards + alarms  | Phase 2               | ⭐⭐ Mid-Senior |
| Python + Boto3 scripting        | Phase 3               | ⭐⭐⭐ Senior   |
| VPC + networking                | Supplemental          | ⭐⭐ Mid-Senior |
| S3 bucket policies              | Phase 3 (remediation) | ⭐⭐ Mid-Senior |

---

## 📁 Project Structure

```
aws-security-platform/
├── README.md                          ← This file
├── pyproject.toml                     ← Commitizen + project config
├── .pre-commit-config.yaml            ← Pre-commit hook definitions
├── .secrets.baseline                  ← detect-secrets baseline
├── CHANGELOG.md                       ← Auto-generated from commits
│
├── cdk/                               ← CDK Python infrastructure
│   ├── app.py                         ← CDK entry point
│   ├── requirements.txt
│   ├── cdk.json
│   └── stacks/
│       ├── __init__.py
│       ├── organizations_stack.py     ← Org structure + SCPs
│       ├── security_hub_stack.py      ← Security Hub + aggregation
│       ├── config_stack.py            ← AWS Config rules
│       ├── lambda_stack.py            ← Lambda functions + IAM roles
│       ├── eventbridge_stack.py       ← EventBridge rules + targets
│       └── identity_center_stack.py   ← SSO permission sets
│
├── lambdas/                           ← Lambda function code
│   ├── remediate_s3_public/
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── remediate_sg_ssh/
│   │   ├── handler.py
│   │   └── requirements.txt
│   ├── alert_iam_rotation/
│   │   └── handler.py
│   ├── remediate_cloudtrail/
│   │   └── handler.py
│   └── alert_root_mfa/
│       └── handler.py
│
├── scripts/                           ← Operational scripts
│   ├── assume_role.sh                 ← Cross-account CLI helper
│   ├── configure_cli_profiles.sh      ← Set up ~/.aws/config
│   ├── suppress_findings.py           ← Bulk suppress false positives
│   ├── inventory_reporter.py          ← Resource inventory across accounts
│   └── smoke_test.py                  ← Post-deploy validation
│
└── .github/
    └── workflows/
        ├── pr-checks.yml              ← Runs on every PR
        ├── deploy-dev.yml             ← Deploys on merge to main
        ├── deploy-staging.yml         ← Manual trigger to staging
        └── deploy-prod.yml            ← Manual trigger to prod
```

---

## 🚀 How to Build This (Order of Operations)

Work through these phases in order. Each phase builds on the previous one.

```
Week 1: Phase 1 (Organizations) + Phase 6 (Pre-commit) + Phase 7 (Conventional Commits)
        → Foundation + code quality tooling in place before writing any infrastructure code

Week 2: Phase 2 (Security Hub + Config) + Phase 5 (CDK structure)
        → Detection layer deployed, CDK pipeline set up

Week 3: Phase 3 (Lambda + EventBridge)
        → Auto-remediation live for 5 finding types

Week 4: Phase 4 (Identity Center) + Phase 8 (GitHub Actions)
        → Access management + full CI/CD pipeline
```

---

## 💰 Rate Negotiation Strategy

**Current offer:** $90/hr C2C × 20 hrs/week = $1,800/week = $7,200/month

**Why you should negotiate to $110–$120/hr:**

1. **The bill rate is higher than $90.** For a State of Georgia engagement through a staffing
   agency, the client is likely paying $130–$160/hr. The agency keeps the spread. $110–$120
   gets you a larger share without pricing yourself out.

2. **This is a multi-skill role.** Security Hub + Organizations + CDK + GitHub Actions +
   Identity Center is not a single-skill role — it's 5+ senior competencies bundled together.
   The job description is worth $130–$150/hr in the open market.

3. **Government engagement premium.** State government engagements have longer tenure
   (12–24 months), predictable hours, and stable payments. That stability has value — you're
   trading hourly rate for certainty. $110/hr with 20 guaranteed hours beats $140/hr with
   inconsistent work.

**Negotiation script:**

> "Based on the scope of the role — multi-account Organizations management, Security Hub
> operations, CDK deployments, and Identity Center administration — and the seniority level
> required, I'm targeting $115/hr. I'm confident I can hit the ground running given my
> experience with [specific relevant work]. Is there flexibility on the rate?"

**Floor:** Do not go below $100/hr C2C for this scope. At $90/hr you're leaving $200–$600/week
on the table.

**If they won't move on rate:** Ask for 25 hours/week instead of 20 at $90/hr.
That's $2,250/week vs $2,000/week — same as getting to $112.50/hr at 20 hours.

---

## 📚 Study Resources Before the Interview

| Topic                    | Resource                                  |
| ------------------------ | ----------------------------------------- |
| AWS Security Hub         | AWS docs: Security Hub User Guide         |
| AWS Organizations + SCPs | AWS docs: Organizations User Guide        |
| AWS CDK Python           | workshop.cdk.dev (free hands-on workshop) |
| EventBridge patterns     | AWS docs: EventBridge event patterns      |
| IAM Identity Center      | AWS docs: IAM Identity Center User Guide  |
| Pre-commit               | pre-commit.com                            |
| Conventional commits     | conventionalcommits.org                   |
| Semantic versioning      | semver.org                                |
| Commitizen               | commitizen.dev                            |

---

_Project status: In progress | Target completion: 4 weeks_
