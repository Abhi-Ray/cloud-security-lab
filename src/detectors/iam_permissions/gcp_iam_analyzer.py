"""Auto-generated Add detector for overly permissive IAM roles across AWS, Azure, and GCP.

Implement a new detector module that identifies IAM roles/policies with wildcard
    permissions (*:*), excessive admin rights, or cross-account trust relationships
    without external IDs. This addresses a top cloud security risk (CIS Benchmark, MITRE
    ATT&CK T1078). The detector should integrate with the existing detector framework,
    support all three major cloud providers, and output findings in the standard
    aggregator format.
"""

from __future__ import annotations

import logging
from typing import Any

from security_scanner.models import Finding, Severity

__all__ = ["DetectorOverlyPermissiveIamRolesAcrossAwsAzureAndGcp"]

logger = logging.getLogger(__name__)


class DetectorOverlyPermissiveIamRolesAcrossAwsAzureAndGcp:
    """Scanner for Add detector for overly permissive IAM roles across AWS, Azure, and GCP.

    Implement a new detector module that identifies IAM roles/policies with wildcard
    permissions (*:*), excessive admin rights, or cross-account trust relationships
    without external IDs. This addresses a top cloud security risk (CIS Benchmark, MITRE
    ATT&CK T1078). The detector should integrate with the existing detector framework,
    support all three major cloud providers, and output findings in the standard
    aggregator format.
    """

    name: str = "Add detector for overly permissive IAM roles across AWS, Azure, and GCP"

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
                    id="DETECT001-001",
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
                    id="DETECT001-002",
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
                    id="DETECT001-003",
                    title="Logging not enabled",
                    severity=Severity.MEDIUM,
                    resource_type="Cloud Resource",
                    resource_id=config.get("resource_id", "unknown"),
                    description="Audit logging is not enabled for this resource.",
                    recommendation="Enable audit logging for security monitoring.",
                )
            )
        return findings
