import pytest

from app.connectors.ssh.client import validate_authorized_directories
from app.core.exceptions import ScopeViolationError
from app.core.scoring import PriorityTier, compute_business_priority
from app.engines.base.context import ScanContext
from app.engines.base.scanner import ScopePolicy
from app.engines.malware.log_anomaly_scanner import analyze_security_logs
from app.engines.malware.yara_fim_scanner import scan_malware_and_fim
from app.engines.secrets.entropy_scanner import SecretEntropyScanner, mask_secret


def test_blueprint_priority_score_example():
    # Exact example from securescan.pdf p. 12: P = 0.5(9) + 0.2(8) + 0.2(9) + 0.1(8) = 8.7
    result = compute_business_priority(
        vulnerability_severity=9,
        asset_exposure=8,
        business_criticality=9,
        detection_confidence=8,
    )
    assert result.score == 8.7
    assert result.tier == PriorityTier.HIGH


def test_scope_policy_blocks_ssrf_targets():
    policy = ScopePolicy()
    for bad_target in ("http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5"):
        ctx = ScanContext(
            tenant_id="org-1",
            asset_id="site-1",
            scope_policy_version="1.0",
            authorized_targets=(bad_target,),
        )
        with pytest.raises(ScopeViolationError):
            policy.validate(ctx)


def test_secret_scanner_masks_secrets_and_ignores_placeholders():
    scanner = SecretEntropyScanner()
    fake_secret = "AKIAIOSFODNN7EXAMPLE1"  # matches placeholder "EXAMPLE"
    real_like = "AKIAZ9X8W7V6U5T4S3R2"

    content = f"""
    AWS_DEMO={fake_secret}
    AWS_PROD={real_like}
    API_KEY="placeholder_not_a_real_secret_value"
    """
    findings = scanner.scan_text(content, location=".env")
    assert len(findings) == 1
    assert findings[0].rule_code == "SEC-AWS-KEY"
    # Raw secret must NEVER appear in evidence
    assert real_like not in findings[0].sanitized_evidence
    assert mask_secret(real_like) in findings[0].sanitized_evidence


def test_ssh_authorized_directory_validation():
    assert validate_authorized_directories(["/var/www/html", "/srv/app/"]) == ["/var/www/html", "/srv/app"]
    for bad in (["/"], ["/var/www; rm -rf /"], ["relative/path"]):
        with pytest.raises(ValueError):
            validate_authorized_directories(bad)


def test_malware_and_fim_scanner_detects_webshell_and_tampering():
    sha, mismatch, findings = scan_malware_and_fim(
        filename="uploads/shell.php",
        content='<?php eval(base64_decode("cGhwaW5mbygpOw==")); ?>',
        expected_sha256="0" * 64,
    )
    assert len(sha) == 64
    assert mismatch is True
    codes = {f.rule_code for f in findings}
    assert "FIM-HASH-MISMATCH" in codes
    assert "MAL-PHP-EVAL-B64" in codes


def test_log_anomaly_scanner_detects_sqli_and_brute_force():
    sample = "\n".join([
        '203.0.113.10 - - "GET /?id=1 UNION SELECT 1,2 HTTP/1.1" 200 100 "-" "sqlmap/1.8"',
        *[f'198.51.100.5 - - "POST /wp-login.php HTTP/1.1" 401 200' for _ in range(6)],
    ])
    res = analyze_security_logs(sample, "access.log")
    assert res.total_lines == 7
    assert any("198.51.100.5" in cmd for cmd in res.recommended_blocks)
    codes = {f.rule_code for f in res.findings}
    assert "LOG-SQLI-PROBE" in codes
    assert "LOG-SCANNER-BOT" in codes
