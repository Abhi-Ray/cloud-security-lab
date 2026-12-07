"""Tests for Add CIS AWS Foundations Benchmark v1.5 support to compliance module."""

from __future__ import annotations


class TestCisAwsFoundationsBenchmarkV15SupportToComplianceModule:
    """Unit tests for CisAwsFoundationsBenchmarkV15SupportToComplianceModule."""

    def test_scan_detects_missing_encryption(self) -> None:
        """Encryption check should flag unencrypted resources."""
        from compliance.frameworks.cis_aws_v15.mappings import (
            CisAwsFoundationsBenchmarkV15SupportToComplianceModule,
        )

        scanner = CisAwsFoundationsBenchmarkV15SupportToComplianceModule()
        config = {
            "resource_id": "test-resource-001",
            "encryption_enabled": False,
            "publicly_accessible": False,
            "logging_enabled": True,
        }
        findings = scanner.scan(config)
        assert any(f.id.endswith("-001") for f in findings)

    def test_scan_detects_public_access(self) -> None:
        """Public access check should flag exposed resources."""
        from compliance.frameworks.cis_aws_v15.mappings import (
            CisAwsFoundationsBenchmarkV15SupportToComplianceModule,
        )

        scanner = CisAwsFoundationsBenchmarkV15SupportToComplianceModule()
        config = {
            "resource_id": "test-resource-002",
            "encryption_enabled": True,
            "publicly_accessible": True,
            "logging_enabled": True,
        }
        findings = scanner.scan(config)
        assert any(f.id.endswith("-002") for f in findings)

    def test_scan_clean_config(self) -> None:
        """A fully-compliant config should produce no findings."""
        from compliance.frameworks.cis_aws_v15.mappings import (
            CisAwsFoundationsBenchmarkV15SupportToComplianceModule,
        )

        scanner = CisAwsFoundationsBenchmarkV15SupportToComplianceModule()
        config = {
            "resource_id": "test-resource-003",
            "encryption_enabled": True,
            "publicly_accessible": False,
            "logging_enabled": True,
        }
        findings = scanner.scan(config)
        assert len(findings) == 0

    def test_scan_detects_missing_logging(self) -> None:
        """Logging check should flag resources without audit logs."""
        from compliance.frameworks.cis_aws_v15.mappings import (
            CisAwsFoundationsBenchmarkV15SupportToComplianceModule,
        )

        scanner = CisAwsFoundationsBenchmarkV15SupportToComplianceModule()
        config = {
            "resource_id": "test-resource-004",
            "encryption_enabled": True,
            "publicly_accessible": False,
            "logging_enabled": False,
        }
        findings = scanner.scan(config)
        assert any(f.id.endswith("-003") for f in findings)
