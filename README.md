
# AWS Self-Healing Security Platform

**Event-Driven Cloud Security Detection, Automated Remediation & Verification**

[![Python](https://img.shields.io/badge/Python-3.14-blue)](https://www.python.org/)
![Testing](https://img.shields.io/badge/Tests-668%20Passed%20Local-success)
[![Status](https://img.shields.io/badge/Status-Under%20Development-orange)](#project-status)
[![AWS](https://img.shields.io/badge/Cloud-AWS-orange)](https://aws.amazon.com/)

---

## 1. Project Overview

The AWS Self-Healing Security Platform is an event-driven cloud security automation project designed to detect AWS security misconfigurations, evaluate remediation policies, execute authorized corrective actions, and verify the resulting security posture.

The platform aims to reduce manual security intervention through controlled, policy-driven remediation while maintaining accountability, auditability, and operational safety.

The initial implementation focuses on securing Amazon S3 buckets against unintended public access.

The repository also includes DevDoc, a local documentation assistant that reviews Git changes, filters project context, and returns drafts for human review. DevDoc does not publish or save drafts automatically. Its separate AI security controls and limitations are documented in [DevDoc AI Security Controls](docs/devdoc-security.md).

**Development approach:** Local-first implementation using Python, automated tests, and mocked AWS interactions before live AWS integration.

## 2. Project Objectives

- Detect AWS security misconfigurations.
- Validate incoming security events.
- Enforce resource-specific remediation policies.
- Prevent unauthorized remediation.
- Execute approved security remediation.
- Prevent harmful duplicate event processing.
- Verify remediation outcomes.
- Maintain structured audit records.
- Monitor security operations through metrics.
- Support controlled recovery from processing failures.

## 3. System Architecture

### 3.1 Current Implementation Architecture

The current implementation is developed and tested locally using Python and mocked AWS interactions. Individual modules exist, but the IAM-03A approval lifecycle is not integrated into a complete remediation path.

**Core processing workflow:**

1. Receive a security event.
2. Validate the event structure and identifiers.
3. Check event idempotency and processing ownership.
4. Evaluate remediation authorization policies.
5. The orchestrator calls remediation without a valid approval grant. The remediation engine therefore fails closed before any S3 operation, including in DRY_RUN mode.
6. The grant-blocked path does not reach post-remediation S3 verification. The orchestrator records the failure through its error and audit path and attempts to emit an optional CloudWatch failure metric when a client is configured.

The current grant lifecycle can reserve approval and rejection decision intents, but it has no audit-confirmed finalization step and cannot issue an audit-confirmed grant. The orchestrator does not yet provide a valid grant to remediation.

### 3.2 Target AWS Architecture

**AWS Config → Amazon EventBridge → AWS Lambda → Policy Evaluation → S3 Remediation → Verification → Audit & Monitoring**

| Technology | Responsibility |
|---|---|
| AWS Config | Security compliance detection |
| Amazon EventBridge | Security event routing |
| AWS Lambda | Event processing and orchestration |
| AWS IAM | Access control and permissions |
| Amazon S3 | Resource remediation and audit evidence storage |
| Amazon CloudWatch | Monitoring, logs and metrics |
| Python | Security automation and remediation logic |
| Terraform | Infrastructure as Code |

*This describes the intended AWS deployment architecture. Live AWS integration and deployment are separate milestones.*

### 3.3 Reference Multi-Account Architecture

The following diagram is maintained as a reference for broader AWS security automation, centralized orchestration, and multi-account architecture planning.

![Reference Multi-Account AWS Security Architecture](architecture/images/reference-multi-account-architecture.jpg)

The reference diagram illustrates additional AWS services and workflows, including:

- AWS Security Hub
- Amazon SQS
- Amazon DynamoDB
- AWS Systems Manager
- AWS Step Functions
- Amazon SNS
- Amazon API Gateway
- AWS CloudTrail
- AWS KMS
- Amazon CloudFront
- AWS WAF
- Amazon Cognito

**Important:** This is a reference architecture, not the current deployed architecture of this project.

See [Architecture Documentation](architecture/architecture.md) for implementation details and reference design information.

## 4. Implemented Components

The following components or modules have been implemented and developed with local automated testing. Their presence does not mean that the approval and remediation workflow is fully integrated or deployed:

| Component | Implementation |
|---|---|
| Event Validator | Validates incoming AWS Config events |
| Policy Engine | Checks the resource type and caller-supplied bucket allowlist; this is not the trusted IAM-03A authorization boundary. |
| S3 Remediation Engine | Requires a valid approval grant; DRY_RUN is the only supported mode and LIVE S3 execution is disabled |
| Verification Engine | Checks remediation outcomes when invoked; the current grant-blocked orchestrator path does not reach verification |
| Centralized Orchestrator | Coordinates existing components but does not yet provide remediation with a valid approval grant |
| Idempotency Manager | Prevents duplicate event processing |
| Lease-Based Processing | Manages event ownership and stale-event recovery |
| Audit Logger | Generates structured audit records |
| Metrics Module | Records security operation metrics |
| Error Handler | Centralizes workflow error handling |

## 5. Security Controls

- Fail-closed remediation authorization.
- Explicit resource allowlisting.
- Event source and event-type validation.
- Required-field validation.
- Event identifier validation.
- Rejection of malformed event identifiers.
- Duplicate event protection.
- Lease-based event ownership.
- Dry-run execution enabled by default.
- Verification engine implemented; the current grant-blocked orchestrated remediation path cannot reach post-remediation verification. Component implementation does not imply workflow integration.
- Structured audit logging.
- Centralized error handling.

Additional adversarial testing and resource validation are ongoing.

### IAM-03A implementation limitations

- Idempotency and reservation state are in memory and process-local; there is no durable or distributed coordination.
- Audit-confirmed approval finalization and grant issuance are not implemented. The current lifecycle cannot issue an executable approval grant.
- There is no authenticated human approval integration. An identity string alone does not authenticate an approver.
- The production authorization-provider composition and wiring remain unresolved. The default store has no provider and proposal creation fails closed without one.
- LIVE S3 execution is disabled. DRY_RUN is the only supported execution mode, but remediation still fails closed unless a valid grant is supplied; the current lifecycle cannot supply one.
- The custom original-event canonicalizer has selected RFC 8785 test-vector coverage; full RFC 8785 compliance has not been established.
- End-to-end autonomous remediation and production readiness are not claimed.

## 6. Testing & Validation

The platform uses Python unit tests and mocked AWS responses during local development.

### 6.1 Latest Recorded Local Test Results (Historical — 13 December 2026)

**Verification date:** December 13, 2026

**Verification type:** Historical local test run recorded on December 13, 2026 (not a fresh run and not GitHub Actions CI results).

| Metric | Result |
|---|---:|
| Full suite passed | 668 |
| Full suite skipped | 4 |
| Full suite subtests passed | 63 |
| Full suite duration | 39.65 seconds |
| Focused IAM/remediation tests passed (`test_approval_workflow.py`, `test_idempotency.py`, `test_remediation_engine.py`) | 74 |
| Focused IAM/remediation subtests passed | 58 |
| Focused IAM/remediation duration | 0.69 seconds |
| Expected deprecation warnings (full and focused runs) | 3 each |
| Test failures (full and focused runs) | 0 each |
| Test framework | pytest |
| Execution environment | Local Python on Windows |

Commands: `python -m pytest -q` and `python -m pytest tests/test_approval_workflow.py tests/test_idempotency.py tests/test_remediation_engine.py -q`

[`documentation/test_results.json`](documentation/test_results.json) records the December 13 full-suite run shown above.

### 6.2 Historical Test Execution Evidence

The screenshot in `screenshots/` records an earlier 91-test run from 19 November 2026. It is retained as historical evidence and does not represent the latest test result.

See the [Screenshots & Evidence](screenshots/README.md) directory for additional implementation and testing evidence.

**Testing qualification:** These results demonstrate local automated testing. They do not establish live AWS deployment or successful execution against real AWS resources.

## 7. Technology Stack

| Technology | Purpose |
|---|---|
| Python | Security automation |
| pytest | Automated testing |
| AWS Config | Configuration compliance |
| Amazon EventBridge | Event-driven architecture |
| AWS Lambda | Serverless execution |
| Amazon S3 | Storage and remediation target |
| AWS IAM | Identity and access management |
| Amazon CloudWatch | Monitoring and metrics |
| Terraform | Infrastructure as Code |
| Git & GitHub | Version control and project documentation |

## 8. Development Roadmap

### Completed

- [x] Core repository and project structure
- [x] Event validation
- [x] Remediation policy engine
- [x] S3 remediation module and fail-closed controls (successful end-to-end remediation and LIVE execution are not implemented)
- [x] Verification engine
- [x] Centralized orchestration
- [x] Structured audit logging
- [x] Security metrics integration
- [x] Centralized error handling
- [x] Idempotency management
- [x] Lease-based event processing
- [x] Local automated test coverage
- [x] Event identifier security validation
- [x] Non-string event identifier rejection
- [x] Initial test execution evidence
- [x] Documentation automation tools and validation tests
- [x] DevDoc AI outbound security hardening
- [x] DevDoc prompt-injection testing for untrusted project-file content (`tests/devdoc/test_prompt_injection_integration.py`)
- [x] ContextBuilder symlink handling; repository documentation records Linux CI verification details in GitHub Actions run [48096213191](https://github.com/BlueBoyx023/AWS-self-healing-security-platform/actions/runs/48096213191), not independently confirmed during this review

### In Progress / Planned

- [ ] Additional AWS adversarial security testing
- [ ] Enhanced S3 resource identifier validation
- [ ] AWS region validation
- [ ] Further orchestrator security testing
- [x] Update and validate security documentation and threat model (22 November 2026)
- [ ] AWS infrastructure implementation
- [ ] Least-privilege IAM policy design and review
- [ ] Isolated AWS integration testing
- [ ] Terraform deployment
- [ ] End-to-end AWS remediation testing
- [ ] Multi-account architecture evaluation

## 9. Project Safety & Deployment

The current development environment prioritizes local testing and mocked AWS interactions.

Before live deployment:

- Use isolated AWS test resources.
- Apply least-privilege IAM permissions.
- Review all remediation permissions.
- Keep production resources outside the remediation allowlist.
- Review AWS costs before deployment.
- Verify remediation behavior before enabling automated actions.
- Never commit AWS credentials, access keys, or secrets.
- Document resource cleanup procedures.

**Live AWS remediation is not claimed by the current local test results.**

## 10. Repository Structure

```text
AWS-self-healing-security-platform/
+-- architecture/              Current and reference AWS architecture
+-- docs/                      AWS security docs, DevDoc security, checkpoint
+-- documentation/             Project status and verified test report
+-- lambda/remediation_engine/  AWS remediation application modules
+-- policies/                  Reserved for future policy definitions
+-- scripts/
|   +-- devdoc/                 Documentation assistant
|   +-- generate_docs.py        Markdown inventory generator
|   +-- validate_docs.py        Documentation consistency checks
|   +-- update_test_results.py  Full test report updater
+-- terraform/                 Reserved for future deployment configuration
+-- tests/                     AWS, DevDoc, and documentation-tool tests
+-- PROJECT_STATUS.md
+-- README.md
```

## 11. Project Status

**Status:** Under Development — Local implementation and automated testing.

**AWS deployment:** Pending isolated AWS integration and deployment testing.

**Architecture:** Current implementation and broader reference architecture documented separately.

## 12. Disclaimer

This is an educational cloud security engineering project.

All testing and deployment must be performed in AWS accounts and environments owned by the developer or explicitly authorized for assessment.

---

**Author:** BlueBoyx023

**Project Focus:** AWS Security Engineering | Cloud Security Automation | Security Remediation | Autonomous Cloud Defense
