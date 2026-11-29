# 🛡️ CloudSecOps - Cloud Security, Audit, Auto-Remediation & Architecture Design Platform


[![Python 3.11](https://img.shields.io/badge/Python-3.11-blue.svg)](https://www.python.org/)
[![AWS Serverless](https://img.shields.io/badge/AWS-Serverless-orange.svg)](https://aws.amazon.com/)


An end-to-end, full-stack **Cloud Security Operations & Compliance Platform** built on AWS. It enables cloud engineers and security teams to connect their AWS accounts, continuously scan infrastructure across **EC2, S3, RDS, IAM, and VPC Security Groups**, calculate risk scores, generate CloudWatch metric dashboards, dispatch severity-routed SNS alerts, produce executive HTML audit reports, and safely auto-remediate misconfigurations with 1 click.

**New: Architecture Design.** Give CloudSecOps the address of a website hosted in the connected account. It maps the AWS resources behind that site, draws the architecture, and reports design faults and improvements.

---

## 🏗️ Architecture Overview

```mermaid
flowchart TD
    subgraph UI ["🖥️ Web Platform & Dashboard (Flask / Dark Glassmorphism)"]
        AUTH["AWS Account Connection\n(CLI Profile / IAM Keys)"]
        SYNC["Live Account Sync Engine"]
        UI_DASH["Interactive Analytics\n& Findings Hub"]
        UI_CW["CloudWatch Hub"]
        UI_SNS["SNS Alerting Center"]
        UI_REP["Weekly Reports Manager"]
        UI_REM["Auto-Remediation Center"]
    end

    subgraph AWS_TARGET ["☁️ Target AWS Account Infrastructure"]
        EC2["Amazon EC2 (Instances, SGs, EBS)"]
        S3["Amazon S3 (Buckets, Policies)"]
        RDS["Amazon RDS (Databases, Backups)"]
        IAM["AWS IAM (Access Keys, Policies)"]
    end

    subgraph ENGINE ["⚙️ Core Detection & Evaluation Engine"]
        AUDITOR["Runtime Auditor Lambda\n(EC2, S3, RDS, IAM, SGs)"]
        COST["Cost Analyzer Lambda\n(Idle EC2, Orphan EBS)"]
        RISK["Risk Scorer Lambda\n(Severity & Cost Weighting)"]
    end

    subgraph STORAGE ["💾 Data & Storage Layer"]
        DDB[("Amazon DynamoDB\n'SecurityFindings'")]
        S3_REP[("Amazon S3\n'cloudsecops-reports'")]
    end

    subgraph DISPATCH ["📣 Alerting & Observability"]
        SNS["Amazon SNS\n'cloudsecops-alerts'"]
        CW["Amazon CloudWatch\n'CloudSecOps-Security-Hub'"]
        ALERTER["Alerter Engine\n(CRITICAL→Now, HIGH→Digest)"]
        REP_GEN["Report Generator\n(HTML + Compliance Grade)"]
    end

    subgraph REMEDIATION ["🔧 Safe Auto-Remediation (5 Fixes)"]
        FIX["Auto-Remediate Engine\n• S3 Public Access Block\n• S3 AES256 Encryption\n• Disable Stale IAM Keys\n• EC2 Mandatory Tags\n• Restrict SG Open Ingress"]
    end

    AUTH -->|Authenticate via STS| AWS_TARGET
    SYNC --> AUDITOR & COST
    AUDITOR & COST --> DDB
    DDB --> RISK
    RISK --> DDB
    DDB --> ALERTER
    ALERTER -->|Urgent & Digest| SNS
    DDB --> CW
    DDB --> REP_GEN
    REP_GEN --> S3_REP
    UI_REM --> FIX
    FIX -->|Patch Misconfiguration| AWS_TARGET
    FIX -->|Update Status to RESOLVED| DDB
```

### Architecture Design pipeline

```mermaid
flowchart LR
    URL["Website URL"] --> PROBE["Outside probe\n(DNS, TLS, headers)"]
    PROBE --> MATCH["Entry-point match\n(in the connected account)"]
    MATCH --> SCAN["Page-source scan\n(back-end addresses)"]
    SCAN --> MAP["Architecture map\n(resources and links)"]
    MAP --> RULES["Design rules\n(findings and score)"]
    RULES --> TAB["Architecture Design tab"]
```

---

## ✨ Key Features & Capabilities

### 1. 🔑 AWS Account Connection & Dynamic Sync (Core Workflow)
- **Zero Friction Authentication**: Connect to any AWS account using an existing local **AWS CLI Profile** (`cloudsecops`, `default`) or **Direct IAM Credentials** (Access Key ID, Secret Key, Session Token, Region).
- **STS Identity Verification**: Automatically resolves `Account ID`, `User ARN`, `Session Role`, and `Region`.
- **Live Pipeline Synchronization**: With one click, runs a synchronized 6-stage scan across the entire infrastructure.

### 2. 🔍 Multi-Service Runtime Security Auditor
- **Amazon S3**: Detects public buckets lacking Public Access Block settings and unencrypted buckets lacking default server-side encryption (SSE-AES256).
- **Amazon EC2**: Identifies instances with direct public IP exposure and instances missing mandatory organizational tags (`Environment`, `Owner`).
- **Amazon RDS**: Flags databases without storage encryption and databases with automated backup retention under 7 days.
- **AWS IAM**: Scans active access keys and flags keys older than 90 days.
- **VPC Security Groups**: Identifies insecure ingress rules exposing sensitive administration ports (`Port 22 SSH`, `Port 3389 RDP`) to the public internet (`0.0.0.0/0`).

### 3. 💰 Cloud Cost Optimization Analyzer
- Identifies idle running EC2 instances with average 7-day CPU utilization under 5%.
- Identifies unattached (orphan) EBS volumes incurring redundant storage costs.
- Calculates estimated monthly cost savings in dollars.

### 4. 📊 Multi-Factor Risk Scoring Engine
- Computes comprehensive risk scores (0–100) based on severity weights:
  - `CRITICAL`: 40 points
  - `HIGH`: 25 points
  - `MEDIUM`: 10 points
  - `LOW`: 5 points
- Dynamic boosts for sensitive resource exposure (S3, IAM, Security Groups: +20 points) and cost waste (+15 points).

### 5. 📧 Severity-Based SNS Alerting
- **Intelligent Routing**:
  - `CRITICAL` findings trigger **immediate real-time alerts** with high-visibility formatting and resource links.
  - `HIGH` findings generate an **aggregated digest summary** grouped by resource type.
  - `MEDIUM` & `LOW` findings are logged to CloudWatch and DynamoDB.
- Self-service email subscription and one-click test alert verification in the UI.

### 6. 📈 CloudWatch Security Hub Dashboard
- Deploys real-time metric widgets to Amazon CloudWatch:
  - Security Findings by Severity (Time Series)
  - Compliance Health Score % (Single Value Gauge)
  - Estimated Monthly Cost Savings (Single Value)
  - Auto-Remediation & Resolution Status (Bar Chart)
  - Flaws Breakdown by AWS Service (Time Series)
- Direct link into the AWS Management Console (`ap-south-1`).

### 7. 📄 Weekly Executive HTML Audit Reports
- Generates polished, standalone, dark-themed HTML executive reports.
- Features Security Health Letter Grades (`Grade A` to `Grade F`) and Compliance Score percentage.
- Comprehensive breakdown of findings, cost savings, and actionable executive recommendations.
- Stores reports locally in `reports/` and uploads to S3 bucket (`cloudsecops-reports-<account_id>`).
- Built-in preview modal and one-click download.

### 8. 🔧 5 Safe Auto-Remediations
Enforces safe, zero-downtime automated fixes without service disruption:
1. `fix_s3_block_public_access`: Enables all 4 S3 Public Access Block settings.
2. `fix_s3_encryption`: Enforces AES256 Default SSE on S3 buckets.
3. `fix_old_iam_key`: Deactivates stale IAM access keys older than 90 days.
4. `fix_ec2_missing_tags`: Injects mandatory `Environment` and `Owner` tags to EC2 instances.
5. `fix_open_security_group`: Revokes 0.0.0.0/0 ingress on SSH (port 22) and RDP (port 3389).
- Supports both **1-Click Single Finding Fix** in the findings table and **Bulk Auto-Remediation**.

> **Review before applying a fix.** A fix is chosen from the finding alone and does not know how a resource is used. For example, enabling Block Public Access on a bucket that hosts a website takes that website offline. The Architecture Design tab can show how a resource is used before you change it.

### 9. 🏗️ Architecture Design (URL-based architecture mapping)
Enter the address of a website hosted in the connected AWS account. CloudSecOps works out what the site is built from and how well it is designed.

**How it works**
1. **Outside probe**: resolves the address and makes one HTTP and one HTTPS request to read the TLS setup, redirect behaviour and security headers.
2. **Entry-point match**: finds the resource in the connected account that the address lands on. This also proves the site belongs to that account.
3. **Page-source scan**: reads the site's own HTML and scripts for the back-end addresses the browser calls.
4. **Architecture map**: collects resources and the links between them, then keeps the part connected to the entry point.
5. **Design rules**: turns the map into findings, each with a severity, a Well-Architected pillar, the evidence and a suggested change.

**What it can map**

| Area | Covered |
| :--- | :--- |
| Entry points | S3 static websites, CloudFront distributions, load balancers (application, network, classic), EC2 instances by public IP |
| Behind the entry point | S3, CloudFront origins, API Gateway (REST and HTTP), Lambda, EventBridge rules and schedules, SNS, DynamoDB |
| How links are found | Request path, event wiring, names in Lambda environment variables, IAM role permissions, addresses in the page source, CloudFormation stack membership |

**What it reports**
- 19 rules across four Well-Architected pillars: Security, Reliability, Performance efficiency and Operational excellence.
- Examples: HTTP-only sites, public website buckets, APIs with no authorization that can reach an outside service, IAM roles shared by several functions, tables without deletion protection.
- An architecture score out of 100 using the same penalty points as the compliance score (Critical 20, High 10, Medium 4, Low 1) and the same A to F grades.
- A diagram of the mapped architecture, the links with their evidence, and a permissions summary per IAM role.

**Safeguards**
- Read-only: no AWS resource is changed, and no auto-fix is applied to these findings.
- Kept apart from the Overview findings, so the compliance score is unaffected.
- Only publicly reachable addresses are probed; internal addresses are refused.
- A site that is not in the connected account is not mapped.
- Environment variable values are never stored or shown (only their names), and e-mail addresses are masked.

**Example result**: on a serverless news-digest application, one URL produced a map of 14 resources and 18 direct links, 12 findings and a score of 64 (Grade C).

**Current limits**
- Links that exist only inside function code cannot be seen.
- One account and one region per analysis.
- Server-based parts behind a load balancer (target groups, EC2, RDS) and cost rules are not mapped yet.
- The latest result is held in memory and is lost when the dashboard restarts.
- Severities and score weights are this project's own choices.

---

## 🚀 Quickstart Guide

### Prerequisites
- Python 3.11+
- AWS Account with AWS CLI configured (or IAM credentials)
- Active DynamoDB table `SecurityFindings` (Primary Key: `finding_id` [String], Sort Key: `timestamp` [String])
- SNS topic `cloudsecops-alerts` (if it is missing, alerts fall back to the first topic in the account)

Create both once per account (see `DEPLOYMENT.md` for the full setup):
```bash
aws dynamodb create-table --table-name SecurityFindings --attribute-definitions AttributeName=finding_id,AttributeType=S AttributeName=timestamp,AttributeType=S --key-schema AttributeName=finding_id,KeyType=HASH AttributeName=timestamp,KeyType=RANGE --billing-mode PAY_PER_REQUEST --region ap-south-1
aws sns create-topic --name cloudsecops-alerts --region ap-south-1
```
The Architecture Design tab needs neither of these; it only needs a connected account.

### Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Puranjay1406/CloudSecOps.git
   cd CloudSecOps
   ```

2. **Create and activate virtual environment**:
   ```bash
   python -m venv venv
   # Windows:
   .\venv\Scripts\activate
   # Linux/macOS:
   source venv/bin/activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r dashboard_requirements.txt
   pip install -r requirements.txt
   ```

4. **Launch the CloudSecOps Dashboard**:
   ```bash
   python app.py
   ```
   Open your browser at **`http://localhost:5000`**.

5. **Connect your AWS Account**:
   - In the top banner, select your active AWS profile (`cloudsecops` or `default`) or input your IAM Access Key & Secret Key.
   - Click **Connect & Sync Account**.
   - Your account findings, compliance grade, CloudWatch widgets, and reports will populate automatically!

6. **Analyze a website's architecture**:
   - Open the **Architecture Design** tab, enter the address of a website hosted in the connected account, and click **Analyze**.
   - Or run it from a terminal:
     ```bash
     python -m architecture_package.analyzer https://your-site.example.com --summary
     python -m architecture_package.analyzer https://your-site.example.com --region ap-south-1
     python -m architecture_package.analyzer https://your-site.example.com --probe-only
     ```
   - The site's region is read from its address when possible. For CloudFront or custom domains, pass `--region` (or connect the dashboard in the application's region).

### Permissions for Architecture Design
The AWS managed policy `ReadOnlyAccess` covers everything it reads. For a narrower policy, allow these read-only actions:
```
cloudfront:ListDistributions          elasticloadbalancing:DescribeLoadBalancers   ec2:DescribeNetworkInterfaces
s3:ListAllMyBuckets                   s3:GetBucketWebsite                          s3:GetBucketPolicyStatus
s3:GetBucketVersioning                s3:GetBucketPublicAccessBlock                s3:GetEncryptionConfiguration
s3:GetBucketNotification              lambda:ListFunctions                         lambda:ListFunctionUrlConfigs
lambda:ListEventSourceMappings        apigateway:GET                               dynamodb:ListTables
dynamodb:DescribeTable                sns:ListTopics                               sns:ListSubscriptions
events:ListRules                      events:ListTargetsByRule                     scheduler:ListSchedules
scheduler:GetSchedule                 iam:ListRolePolicies                         iam:GetRolePolicy
iam:ListAttachedRolePolicies          iam:GetPolicy                                iam:GetPolicyVersion
cloudformation:DescribeStackResources
```
A service the credentials cannot read is skipped and listed under "Coverage notes"; the rest of the analysis still runs.

---

## 📁 Architecture Design Module Layout

| File | Purpose |
| :--- | :--- |
| `architecture_package/analyzer.py` | Runs the five steps in order; also the command-line entry point |
| `architecture_package/probe.py` | Outside probe: DNS, TLS, redirect and security headers |
| `architecture_package/matcher.py` | Finds the entry-point resource in the connected account |
| `architecture_package/frontend_scan.py` | Reads the page source for back-end addresses |
| `architecture_package/discovery.py` | Collects resources and links, and builds the architecture map |
| `architecture_package/rules.py` | Design rules, score and grade |
| `templates/dashboard.html` | The Architecture Design tab |

---

## 🧪 Running Automated Tests

Run the complete pipeline test suite:
```bash
python -m unittest tests/test_full_pipeline.py
```
Or run with pytest:
```bash
pytest tests/test_full_pipeline.py -v
```

---

## 📋 REST API Reference

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `/api/account-info` | `GET` | Returns active account ID, IAM identity, region, and sync status |
| `/api/connect-aws` | `POST` | Authenticates and connects AWS account via profile or keys |
| `/api/disconnect-aws` | `POST` | Disconnects the current AWS session |
| `/api/sync-account` | `POST` | Executes full end-to-end sync scan and updates all metrics |
| `/api/findings` | `GET` | Fetches all detected security findings from DynamoDB |
| `/api/summary` | `GET` | Summary statistics, severity breakdown, compliance score, and savings |
| `/api/cloudwatch/preview` | `GET` | Returns CloudWatch dashboard schema and AWS console URL |
| `/api/cloudwatch/deploy` | `POST` | Deploys/updates CloudWatch dashboard widgets in AWS |
| `/api/sns/status` | `GET` | Returns SNS topic ARN and subscriber list |
| `/api/sns/subscribe` | `POST` | Subscribes an email to security alert notifications |
| `/api/sns/test` | `POST` | Dispatches a sample security alert email |
| `/api/trigger-report` | `POST` | Generates a new executive HTML report |
| `/api/reports` | `GET` | Lists all generated audit reports |
| `/api/reports/download/<file>` | `GET` | Downloads specified HTML report |
| `/api/reports/preview/<file>` | `GET` | Opens report preview |
| `/api/remediate-finding/<id>` | `POST` | Safely remediates a single specific finding |
| `/api/trigger-auto-remediate` | `POST` | Runs auto-remediation engine for all eligible findings |
| `/api/architecture/analyze` | `POST` | Maps the architecture behind a website URL in the connected account and returns design findings |
| `/api/architecture/latest` | `GET` | Returns the most recent architecture analysis |

---

## 🛡️ License & Authors
- Core platform (auditor, cost analyzer, risk scorer, alerting, reports, auto-remediation and dashboard) developed by **Sharanaprabhu** for advanced Cloud Security Operations & DevSecOps Engineering.
- Architecture Design module (URL-based architecture mapping, design rules and dashboard tab) developed by **Venkata_Puranjay**.