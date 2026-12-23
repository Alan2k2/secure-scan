import re

from app.engines.base.context import RawFinding, ScanContext
from app.engines.base.scanner import BaseScanner

SAST_RULES: list[tuple[str, str, str, str, str, float, re.Pattern[str], str]] = [
    (
        "SAST-SQLI-CONCAT",
        "Potential SQL Injection via String Concatenation",
        "Injection",
        "CWE-89",
        "high",
        8.5,
        re.compile(
            r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\.\s*\$_(?:GET|POST|REQUEST)|"
            r"\+\s*(?:req\.|request\.|user_|input)|f[\"'][^\"']*\{[^}]+\})"
        ),
        "Use parameterized queries / prepared statements or safe ORM query builders instead of concatenating untrusted input.",
    ),
    (
        "SAST-SQLI-LARAVEL-RAW",
        "Unparameterized Laravel DB::raw / whereRaw Query",
        "Injection",
        "CWE-89",
        "high",
        8.0,
        re.compile(r"(?:DB::raw|whereRaw|orderByRaw|selectRaw)\s*\(\s*[\"'][^\"']*\$[a-zA-Z_]"),
        "Pass user-controlled values as parameter bindings (e.g., whereRaw('email = ?', [$email])).",
    ),
    (
        "SAST-SQLI-WPDB",
        "Unprepared WordPress $wpdb Query",
        "Injection",
        "CWE-89",
        "high",
        8.5,
        re.compile(r"\$wpdb->(?:query|get_results|get_var|get_row)\s*\(\s*[\"'][^\"']*\$"),
        "Wrap dynamic SQL with $wpdb->prepare() before passing to $wpdb->query() or get_results().",
    ),
    (
        "SAST-CMD-INJECTION",
        "Unsafe OS Command Execution with Dynamic Input",
        "Injection",
        "CWE-78",
        "critical",
        8.5,
        re.compile(
            r"(?:shell_exec|exec|system|passthru|os\.system|child_process\.exec|subprocess\.(?:Popen|run))\s*\([^)]*(?:\$_|\+|req\.|shell\s*=\s*True)"
        ),
        "Avoid invoking a shell with untrusted input; use argument arrays and strict allowlist validation.",
    ),
    (
        "SAST-PHP-DESERIALIZE",
        "Unsafe PHP unserialize() on User Input (Object Injection)",
        "Injection",
        "CWE-502",
        "critical",
        9.0,
        re.compile(r"\bunserialize\s*\(\s*(?:\$_|\$[a-zA-Z_])"),
        "Use json_decode() instead of unserialize(), or pass ['allowed_classes' => false].",
    ),
    (
        "SAST-PHP-LFI-SSRF",
        "Potential Local File Inclusion / SSRF via User-Controlled Path",
        "File and Network Handling",
        "CWE-98",
        "high",
        8.5,
        re.compile(r"\b(?:include|include_once|require|require_once|file_get_contents)\s*\(\s*\$_(?:GET|POST|REQUEST)"),
        "Never pass raw request parameters into include/require/file_get_contents; enforce a strict allowlist.",
    ),
    (
        "SAST-XSS-UNESCAPED",
        "Potential Cross-Site Scripting (Unescaped Output)",
        "Browser and API",
        "CWE-79",
        "medium",
        7.5,
        re.compile(r"(?:echo\s+\$_(?:GET|POST|REQUEST)|dangerouslySetInnerHTML|\.innerHTML\s*=|\{!!\s*\$)"),
        "Encode output for the HTML context (Blade {{ }}, esc_html(), or sanitized DOM APIs).",
    ),
    (
        "SAST-PY-PICKLE",
        "Unsafe Python Deserialization (pickle.loads / yaml.load)",
        "Injection",
        "CWE-502",
        "critical",
        9.0,
        re.compile(r"(?:pickle\.loads?\s*\(|yaml\.load\s*\([^)]*\))"),
        "Use json.loads() or yaml.safe_load() instead of unsafe deserializers.",
    ),
    (
        "SAST-JS-EVAL",
        "Dynamic JavaScript eval() / new Function() Execution",
        "Injection",
        "CWE-95",
        "high",
        8.0,
        re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        "Eliminate eval() and new Function(); parse structured data safely with JSON.parse().",
    ),
    (
        "SAST-TLS-VERIFY-OFF",
        "TLS Certificate Verification Explicitly Disabled",
        "Cryptography / Configuration",
        "CWE-295",
        "high",
        9.0,
        re.compile(r"(?:verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|rejectUnauthorized\s*:\s*false)"),
        "Keep TLS certificate verification enabled in all HTTP clients to prevent MITM attacks.",
    ),
    (
        "SAST-DEBUG-MODE",
        "Debug Mode Enabled in Configuration",
        "Cryptography / Configuration",
        "CWE-489",
        "medium",
        9.0,
        re.compile(r"(?i)(?:APP_DEBUG\s*=\s*true|DEBUG\s*=\s*True|WP_DEBUG['\"]\s*,\s*true)"),
        "Disable debug mode in production environments to prevent stack trace and secret disclosure.",
    ),
    (
        "SAST-WEAK-HASH",
        "Weak Cryptographic Hash Used for Sensitive Data",
        "Cryptography / Configuration",
        "CWE-328",
        "medium",
        7.0,
        re.compile(r"(?i)\b(?:md5|sha1)\s*\(\s*\$?(?:pass|pwd|password|token)"),
        "Use Argon2id or bcrypt for password hashing and SHA-256/SHA-3 for integrity verification.",
    ),
]


class SQLAndSASTScanner(BaseScanner):
    """
    Algorithm 1 (securescan.pdf p. 9): Multi-language static analysis for PHP, Laravel,
    WordPress, Python, and JavaScript/Node.js.
    """

    name = "sast_sql"

    def scan_code(self, code: str, filename: str = "uploaded_snippet.php") -> list[RawFinding]:
        findings: list[RawFinding] = []
        lines = code.splitlines()
        for line_no, line in enumerate(lines, start=1):
            for rule_code, title, category, cwe_id, severity, confidence, pattern, remediation in SAST_RULES:
                if pattern.search(line):
                    snippet = line.strip()[:160]
                    findings.append(
                        RawFinding(
                            rule_code=rule_code,
                            title=title,
                            category=category,
                            detection_method="sast",
                            severity=severity,
                            confidence=confidence,
                            location=f"{filename}:{line_no}",
                            sanitized_evidence=f"Line {line_no}: {snippet}",
                            remediation=remediation,
                            cwe_id=cwe_id,
                            limitations="Static single-file analysis; confirm cross-file sanitization in review.",
                        )
                    )
        return findings

    async def scan(self, context: ScanContext) -> list[RawFinding]:
        code = context.metadata.get("inline_content", "")
        if not code:
            return []
        return self.scan_code(code, filename=context.metadata.get("location", "snippet"))
