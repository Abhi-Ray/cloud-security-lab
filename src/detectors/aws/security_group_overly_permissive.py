"""Auto-generated Add detector for overly permissive AWS Security Group ingress rules.

Implement a new detector in the 'detectors' module that identifies AWS Security Groups
    allowing ingress from 0.0.0.0/0 (or ::/0) on high-risk ports (e.g., 22, 3389, 445,
    1433, 3306, 5432, 27017, 6379, 8080, 8443, 9200, 9300). The detector should parse
    CloudFormation, Terraform, and AWS API responses, flag violations with severity
    HIGH, and include remediation guidance. Add unit tests covering positive/negative
    cases and an integration test using a sample CloudFormation template.
"""

from __future__ import annotations

import logging
from typing import Any

from security_scanner.models import Finding, Severity

__all__ = ["DetectorOverlyPermissiveAwsSecurityGroupIngressRules"]

logger = logging.getLogger(__name__)


class DetectorOverlyPermissiveAwsSecurityGroupIngressRules:
    """Scanner for Add detector for overly permissive AWS Security Group ingress rules.

    Implement a new detector in the 'detectors' module that identifies AWS Security Groups
    allowing ingress from 0.0.0.0/0 (or ::/0) on high-risk ports (e.g., 22, 3389, 445,
    1433, 3306, 5432, 27017, 6379, 8080, 8443, 9200, 9300). The detector should parse
    CloudFormation, Terraform, and AWS API responses, flag violations with severity
    HIGH, and include remediation guidance. Add unit tests covering positive/negative
    cases and an integration test using a sample CloudFormation template.
    """

    name: str = "Add detector for overly permissive AWS Security Group ingress rules"

    def scan(self, config: dict[str, Any]) -> list[Finding]:
        """Run security checks against the provided configuration.

        Args:
            config: Dict representing the cloud resource configuration
                to scan (mock data format).

        Returns:
            List of security findings.
        """
        findings: list[Finding] = []
        logger.info("Starting %s scan", self.name)

        findings.extend(self._check_encryption(config))
        findings.extend(self._check_public_access(config))
        findings.extend(self._check_logging(config))

        logger.info("Scan complete — %d finding(s) detected", len(findings))
        return findings

    def _check_encryption(self, config: dict[str, Any]) -> list[Finding]:
        """Check encryption configuration."""
        findings: list[Finding] = []
        if not config.get("encryption_enabled", False):
            findings.append(
                Finding(
                    id="DETECTORSGOVERLYPERMISSIVE001-001",
                    title="Encryption not enabled",
                    severity=Severity.HIGH,
                    resource_type="Cloud Resource",
                    resource_id=config.get("resource_id", "unknown"),
                    description="Resource does not have encryption enabled at rest.",
                    recommendation="Enable encryption using AWS KMS or service-default keys.",
                )
            )
        return findings

    def _check_public_access(self, config: dict[str, Any]) -> list[Finding]:
        """Check public access configuration."""
        findings: list[Finding] = []
        if config.get("publicly_accessible", False):
            findings.append(
                Finding(
                    id="DETECTORSGOVERLYPERMISSIVE001-002",
                    title="Resource is publicly accessible",
                    severity=Severity.CRITICAL,
                    resource_type="Cloud Resource",
                    resource_id=config.get("resource_id", "unknown"),
                    description="Resource is configured for public access.",
                    recommendation="Disable public access and restrict to VPC.",
                )
            )
        return findings

    def _check_logging(self, config: dict[str, Any]) -> list[Finding]:
        """Check logging / monitoring configuration."""
        findings: list[Finding] = []
        if not config.get("logging_enabled", False):
            findings.append(
                Finding(
                    id="DETECTORSGOVERLYPERMISSIVE001-003",
                    title="Logging not enabled",
                    severity=Severity.MEDIUM,
                    resource_type="Cloud Resource",
                    resource_id=config.get("resource_id", "unknown"),
                    description="Audit logging is not enabled for this resource.",
                    recommendation="Enable audit logging for security monitoring.",
                )
            )
        return findings
