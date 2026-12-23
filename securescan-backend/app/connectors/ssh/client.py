from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import posixpath
import re
import shlex

import asyncssh

from app.engines.base.context import RawFinding
from app.engines.malware.yara_fim_scanner import scan_malware_and_fim
from app.engines.sast.sql_scanner import SQLAndSASTScanner
from app.engines.secrets.entropy_scanner import SecretEntropyScanner

SAFE_DIR_RE = re.compile(r"^/[a-zA-Z0-9._/\-]+$")

FRAMEWORK_MARKERS: list[tuple[str, str]] = [
    ("artisan", "Laravel / PHP"),
    ("composer.json", "PHP"),
    ("wp-includes", "WordPress"),
    ("wp-config.php", "WordPress"),
    ("manage.py", "Django"),
    ("next.config.js", "Next.js"),
    ("next.config.mjs", "Next.js"),
    ("next.config.ts", "Next.js"),
    ("package.json", "Node.js / JavaScript"),
    ("requirements.txt", "Python"),
    ("pyproject.toml", "Python"),
    ("docker-compose.yml", "Docker Compose"),
    ("index.html", "Static Web"),
]


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S UTC")


def parse_ssh_target(target: str, default_user: str = "root", default_port: int = 22) -> tuple[str, str, int]:
    raw = target.strip()
    port = default_port
    user = default_user

    if raw.lower().startswith("ssh "):
        raw = raw[4:].strip()

    port_match = re.search(r"-p\s+(\d+)", raw)
    if port_match:
        port = int(port_match.group(1))
        raw = re.sub(r"-p\s+\d+", "", raw).strip()

    host_token = raw.split()[-1] if raw.split() else ""
    if "@" in host_token:
        user, host_token = host_token.split("@", 1)

    if ":" in host_token and host_token.count(":") == 1:
        h, p = host_token.split(":", 1)
        if p.isdigit():
            host_token, port = h, int(p)

    hostname = host_token.strip()
    if not hostname:
        raise ValueError("Could not parse a valid SSH hostname or IP address")
    return user.strip() or default_user, hostname, port


@dataclass
class CodebaseSecurityCheck:
    name: str
    passed: bool
    detail: str


@dataclass
class WordPressPluginInfo:
    name: str
    version: str
    directory: str


@dataclass
class DiscoveredApp:
    directory: str
    domains: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    sensitive_files: list[str] = field(default_factory=list)
    source_files_scanned: int = 0
    file_summary: str = ""
    wp_version: str | None = None
    wp_plugins: list[WordPressPluginInfo] = field(default_factory=list)
    plugin_error_lines: list[str] = field(default_factory=list)
    security_checks: list[CodebaseSecurityCheck] = field(default_factory=list)


@dataclass
class SshAuditResult:
    connected: bool
    host_key_fingerprint: str | None = None
    ssh_user: str | None = None
    is_root: bool = False
    os_info: str | None = None
    web_server_detected: str | None = None
    open_ports: list[str] = field(default_factory=list)
    discovered_domains: list[str] = field(default_factory=list)
    discovered_apps: list[DiscoveredApp] = field(default_factory=list)
    vhosts: list[str] = field(default_factory=list)
    findings: list[RawFinding] = field(default_factory=list)
    category_summary: dict[str, int] = field(default_factory=dict)
    logs: list[str] = field(default_factory=list)
    error: str | None = None


def validate_authorized_directories(directories: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in directories:
        d = posixpath.normpath(raw.strip())
        if not d or d == "/" or not SAFE_DIR_RE.match(d) or ".." in d.split("/"):
            raise ValueError(f"Invalid or overly broad authorized directory: {raw!r}")
        cleaned.append(d)
    if not cleaned:
        raise ValueError("At least one specific authorized directory (e.g. /var/www/html) is required")
    return cleaned


class AsyncSSHConnector:
    """
    Comprehensive non-destructive server-side cybersecurity auditor over AsyncSSH:
    1. SSH, UFW firewall, open listening ports, PHP & MySQL config hardening.
    2. Hosted domain & web root auto-discovery (Nginx, Apache, /var/www, /home).
    3. Deep MySQL / SQL injection sweep across full PHP/Laravel/WordPress/Python/JS codebases.
    4. WordPress core version, plugin inventory, wp-config hardening, and plugin/PHP error log analysis.
    5. Full-tree Malware & Webshell detection (PHP in uploads/, obfuscated eval/base64, reverse shells).
    6. Config permissions (.env, wp-config.php), .git exposure, and masked secret scanning.
    """

    async def run_audit(
        self,
        *,
        hostname: str,
        port: int,
        username: str,
        private_key: str | None = None,
        password: str | None = None,
        authorized_directories: list[str],
        expected_host_fingerprint: str | None = None,
        timeout_seconds: int = 20,
    ) -> SshAuditResult:
        dirs = validate_authorized_directories(authorized_directories)
        logs: list[str] = [f"[{_ts()}] [INIT] Connecting via SSH to {username}@{hostname}:{port}..."]

        connect_kwargs: dict = {
            "host": hostname,
            "port": port,
            "username": username,
            "known_hosts": None,
            "connect_timeout": timeout_seconds,
        }
        if private_key and private_key.strip():
            connect_kwargs["client_keys"] = [asyncssh.import_private_key(private_key.strip())]
        elif password:
            connect_kwargs["password"] = password
        else:
            return SshAuditResult(
                connected=False,
                logs=logs,
                error="Provide either an SSH private key (preferred) or a temporary password.",
            )

        try:
            async with asyncssh.connect(**connect_kwargs) as conn:
                server_key = conn.get_server_host_key()
                fingerprint = None
                if server_key is not None:
                    digest = hashlib.sha256(server_key.encode_ssh_public()).hexdigest()
                    fingerprint = f"SHA256:{digest[:32]}"

                if expected_host_fingerprint and fingerprint != expected_host_fingerprint.strip():
                    return SshAuditResult(
                        connected=False,
                        host_key_fingerprint=fingerprint,
                        logs=logs,
                        error=(
                            f"SSH host key fingerprint mismatch! Expected {expected_host_fingerprint}, "
                            f"got {fingerprint}."
                        ),
                    )

                logs.append(f"[{_ts()}] [AUTH] Encrypted SSH session established ({fingerprint})")
                findings: list[RawFinding] = []
                target_loc = f"{hostname}:{port}"

                # 1. Identity, OS, Web Server & Listening Ports
                whoami = (await conn.run("whoami", check=False)).stdout.strip()
                uid_str = (await conn.run("id -u", check=False)).stdout.strip()
                os_info = (await conn.run("uname -sr", check=False)).stdout.strip()
                is_root = uid_str == "0" or whoami == "root"
                logs.append(f"[{_ts()}] [HOST] User={whoami} (uid={uid_str}) | OS={os_info}")

                ws_res = await conn.run(
                    "(nginx -v 2>&1 || apache2 -v 2>&1 || httpd -v 2>&1 || echo 'Unknown') | head -n 1",
                    check=False,
                )
                web_server_detected = (ws_res.stdout or "Unknown").strip()[:100]
                logs.append(f"[{_ts()}] [STACK] Web server: {web_server_detected}")

                ports_res = await conn.run(
                    "ss -tlnp 2>/dev/null | awk 'NR>1 {print $4, $6}' | head -n 25 || true",
                    check=False,
                )
                open_ports = [p.strip() for p in (ports_res.stdout or "").splitlines() if p.strip()]
                logs.append(f"[{_ts()}] [NET] Detected {len(open_ports)} listening TCP socket(s)")

                # Check if MySQL (3306) or Redis (6379) is publicly bound (0.0.0.0 / *)
                for line in open_ports:
                    if re.search(r"(?:0\.0\.0\.0|\*|\[::\]):3306\b", line):
                        findings.append(
                            RawFinding(
                                rule_code="DB-MYSQL-PUBLIC-PORT",
                                title="MySQL / MariaDB Listening on Public Interface (0.0.0.0:3306)",
                                category="Database Security",
                                detection_method="ssh_db_audit",
                                severity="critical",
                                confidence=9.5,
                                location=f"{hostname}:3306",
                                sanitized_evidence=f"Socket listening publicly: {line[:120]}",
                                remediation="Set 'bind-address = 127.0.0.1' in /etc/mysql/mysql.conf.d/mysqld.cnf and block port 3306 in UFW.",
                                cwe_id="CWE-284",
                            )
                        )
                    if re.search(r"(?:0\.0\.0\.0|\*|\[::\]):6379\b", line):
                        findings.append(
                            RawFinding(
                                rule_code="DB-REDIS-PUBLIC-PORT",
                                title="Redis Listening on Public Interface (0.0.0.0:6379)",
                                category="Database Security",
                                detection_method="ssh_db_audit",
                                severity="critical",
                                confidence=9.5,
                                location=f"{hostname}:6379",
                                sanitized_evidence=f"Socket listening publicly: {line[:120]}",
                                remediation="Bind Redis to 127.0.0.1 and enforce requirepass / ACLs.",
                                cwe_id="CWE-284",
                            )
                        )

                if is_root:
                    findings.append(
                        RawFinding(
                            rule_code="SSH-ROOT-SCAN-ACCOUNT",
                            title="SSH Scan Connected as Root Account",
                            category="Server Hardening",
                            detection_method="ssh_audit",
                            severity="high",
                            confidence=10.0,
                            location=target_loc,
                            sanitized_evidence="Connected SSH user has UID 0 (root).",
                            remediation="Create a dedicated least-privilege SSH audit user with read-only access to approved web directories.",
                            cwe_id="CWE-250",
                        )
                    )

                # 2. Server SSHD, UFW Firewall, PHP.ini & MySQL Config Hardening
                logs.append(f"[{_ts()}] [HARDENING] Checking sshd_config, UFW firewall, php.ini & MySQL config...")
                sshd_cfg = (await conn.run("cat /etc/ssh/sshd_config 2>/dev/null || true", check=False)).stdout or ""
                if re.search(r"(?im)^\s*PermitRootLogin\s+yes\b", sshd_cfg):
                    findings.append(
                        RawFinding(
                            rule_code="SRV-SSH-ROOT",
                            title="SSH Direct Root Login Enabled (sshd_config)",
                            category="Server Hardening",
                            detection_method="ssh_audit",
                            severity="high",
                            confidence=9.5,
                            location=f"{target_loc}:/etc/ssh/sshd_config",
                            sanitized_evidence="PermitRootLogin yes detected in /etc/ssh/sshd_config.",
                            remediation="Set 'PermitRootLogin no' and reload sshd.",
                            cwe_id="CWE-16",
                        )
                    )
                if re.search(r"(?im)^\s*PasswordAuthentication\s+yes\b", sshd_cfg):
                    findings.append(
                        RawFinding(
                            rule_code="SRV-SSH-PASS",
                            title="SSH Password Authentication Enabled (sshd_config)",
                            category="Server Hardening",
                            detection_method="ssh_audit",
                            severity="medium",
                            confidence=9.0,
                            location=f"{target_loc}:/etc/ssh/sshd_config",
                            sanitized_evidence="PasswordAuthentication yes detected in /etc/ssh/sshd_config.",
                            remediation="Disable PasswordAuthentication and enforce SSH public-key authentication.",
                            cwe_id="CWE-309",
                        )
                    )

                ufw_res = await conn.run("ufw status 2>/dev/null | head -n 1 || true", check=False)
                if "inactive" in (ufw_res.stdout or "").lower():
                    findings.append(
                        RawFinding(
                            rule_code="SRV-FW-OFF",
                            title="Host Firewall (UFW) Is Inactive",
                            category="Server Hardening",
                            detection_method="ssh_audit",
                            severity="high",
                            confidence=9.5,
                            location=target_loc,
                            sanitized_evidence="ufw status reported 'Status: inactive'.",
                            remediation="Enable UFW and allow only required ports (22/SSH, 80, 443).",
                            cwe_id="CWE-16",
                        )
                    )

                # PHP.ini security checks
                php_ini = (
                    await conn.run(
                        "grep -hE '^\\s*(display_errors|expose_php|allow_url_include)\\s*=' /etc/php/*/*/php.ini /etc/php.ini 2>/dev/null | head -n 20 || true",
                        check=False,
                    )
                ).stdout or ""
                if re.search(r"(?im)^\s*display_errors\s*=\s*(On|1)\b", php_ini):
                    findings.append(
                        RawFinding(
                            rule_code="PHP-DISPLAY-ERRORS",
                            title="PHP display_errors Enabled in php.ini",
                            category="PHP & Web Hardening",
                            detection_method="ssh_audit",
                            severity="medium",
                            confidence=9.0,
                            location=f"{hostname}:php.ini",
                            sanitized_evidence="display_errors = On leaks file paths and stack traces to visitors.",
                            remediation="Set 'display_errors = Off' and 'log_errors = On' in production php.ini.",
                            cwe_id="CWE-209",
                        )
                    )
                if re.search(r"(?im)^\s*allow_url_include\s*=\s*(On|1)\b", php_ini):
                    findings.append(
                        RawFinding(
                            rule_code="PHP-ALLOW-URL-INCLUDE",
                            title="PHP allow_url_include Enabled (Remote File Inclusion Risk)",
                            category="PHP & Web Hardening",
                            detection_method="ssh_audit",
                            severity="critical",
                            confidence=9.5,
                            location=f"{hostname}:php.ini",
                            sanitized_evidence="allow_url_include = On permits remote PHP file inclusion.",
                            remediation="Set 'allow_url_include = Off' in php.ini immediately.",
                            cwe_id="CWE-98",
                        )
                    )

                # 3. Discover Hosted Domains & Virtual Host Roots
                logs.append(f"[{_ts()}] [DISCOVER] Parsing Nginx/Apache virtual hosts & web roots...")
                vhost_files_cmd = (
                    "grep -H -E '^\\s*(server_name|ServerName|ServerAlias|root|DocumentRoot)\\s+' "
                    "/etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf "
                    "/etc/apache2/sites-enabled/* /etc/httpd/conf.d/*.conf 2>/dev/null | head -n 120 || true"
                )
                vhost_raw = (await conn.run(vhost_files_cmd, check=False)).stdout or ""
                vhosts = [line.strip() for line in vhost_raw.splitlines() if line.strip()]

                file_domains: dict[str, list[str]] = {}
                file_roots: dict[str, list[str]] = {}
                all_domains: list[str] = []

                for line in vhosts:
                    if ":" not in line:
                        continue
                    vfile, directive = line.split(":", 1)
                    d_str = directive.strip().rstrip(";")
                    m_dom = re.match(r"^(?:server_name|ServerName|ServerAlias)\s+(.+)$", d_str, re.I)
                    if m_dom:
                        for tok in m_dom.group(1).split():
                            dom = tok.strip().strip(";").lower()
                            if dom and dom not in {"_", "localhost", "127.0.0.1"} and "." in dom:
                                file_domains.setdefault(vfile, [])
                                if dom not in file_domains[vfile]:
                                    file_domains[vfile].append(dom)
                                if dom not in all_domains:
                                    all_domains.append(dom)
                    m_root = re.match(r"^(?:root|DocumentRoot)\s+(/[^\s;\"']+)", d_str, re.I)
                    if m_root:
                        ad = posixpath.normpath(m_root.group(1))
                        if ad != "/" and SAFE_DIR_RE.match(ad):
                            file_roots.setdefault(vfile, [])
                            if ad not in file_roots[vfile]:
                                file_roots[vfile].append(ad)

                dir_to_domains: dict[str, list[str]] = {}
                for vfile, roots in file_roots.items():
                    doms = file_domains.get(vfile, [])
                    for r in roots:
                        dir_to_domains.setdefault(r, [])
                        for d in doms:
                            if d not in dir_to_domains[r]:
                                dir_to_domains[r].append(d)
                        if r not in dirs:
                            dirs.append(r)

                sub_res = await conn.run(
                    "find /var/www /home -maxdepth 3 \\( -name 'artisan' -o -name 'wp-config.php' -o -name 'package.json' -o -name 'manage.py' -o -name 'composer.json' \\) 2>/dev/null | head -n 15 || true",
                    check=False,
                )
                for marker_path in (sub_res.stdout or "").splitlines():
                    parent = posixpath.dirname(marker_path.strip())
                    if parent and parent != "/" and SAFE_DIR_RE.match(parent) and parent not in dirs:
                        dirs.append(parent)

                logs.append(
                    f"[{_ts()}] [DISCOVER] Found {len(all_domains)} domain(s) and {len(dirs)} codebase director(ies)."
                )

                # 4. Deep Codebase Audit per Directory: MySQL Injection, WordPress Plugins/Errors, Malware, Secrets
                discovered: list[DiscoveredApp] = []
                secret_scanner = SecretEntropyScanner()
                sast_scanner = SQLAndSASTScanner()

                for directory in dirs[:12]:
                    qdir = shlex.quote(directory)
                    exists_res = await conn.run(f"test -d {qdir} && echo YES || echo NO", check=False)
                    if exists_res.stdout.strip() != "YES":
                        continue

                    ls_res = await conn.run(f"ls -1A {qdir} 2>/dev/null || true", check=False)
                    entries = set((ls_res.stdout or "").splitlines())
                    if not entries:
                        continue

                    frameworks: list[str] = []
                    for marker, fw in FRAMEWORK_MARKERS:
                        if marker in entries and fw not in frameworks:
                            frameworks.append(fw)
                    if not frameworks:
                        frameworks = ["Unidentified / Static"]

                    counts_res = await conn.run(
                        f"find {qdir} -maxdepth 4 -type f \\( -name '*.php' -o -name '*.js' -o -name '*.ts' -o -name '*.py' \\) "
                        f"-not -path '*/node_modules/*' -not -path '*/vendor/*' 2>/dev/null | head -n 300 || true",
                        check=False,
                    )
                    code_files = [p.strip() for p in (counts_res.stdout or "").splitlines() if p.strip()]
                    php_c = sum(1 for p in code_files if p.endswith(".php"))
                    js_c = sum(1 for p in code_files if p.endswith((".js", ".ts")))
                    py_c = sum(1 for p in code_files if p.endswith(".py"))
                    file_summary = f"{len(code_files)} source files (PHP: {php_c}, JS/TS: {js_c}, Python: {py_c})"
                    logs.append(f"[{_ts()}] [CODEBASE] Auditing {directory} ({', '.join(frameworks)}) | {file_summary}")

                    checks: list[CodebaseSecurityCheck] = []

                    # 4a. Deep MySQL / SQL Injection Full-Tree Grep Sweep
                    sqli_cmd = (
                        f"grep -rnE --include='*.php' --include='*.py' --include='*.js' --include='*.ts' "
                        f"--exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=.git "
                        f"\"(mysqli_query|mysql_query|->query\\(|wpdb->query|wpdb->get_results|DB::raw|whereRaw|orderByRaw|cursor\\.execute).*(\\\\$_(GET|POST|REQUEST|COOKIE)|\\\\\\$[a-zA-Z_]|f['\\\"]|\\+\\s*req\\.)\" "
                        f"{qdir} 2>/dev/null | head -n 20 || true"
                    )
                    sqli_out = (await conn.run(sqli_cmd, check=False)).stdout or ""
                    sqli_lines = [l.strip() for l in sqli_out.splitlines() if l.strip()]
                    for hit in sqli_lines[:10]:
                        parts = hit.split(":", 2)
                        loc = f"{hostname}:{parts[0]}:{parts[1]}" if len(parts) >= 2 else f"{hostname}:{directory}"
                        snippet = parts[2].strip()[:140] if len(parts) >= 3 else hit[:140]
                        if "prepare(" in snippet.lower():
                            continue
                        findings.append(
                            RawFinding(
                                rule_code="SAST-MYSQL-INJECTION",
                                title="Potential MySQL / SQL Injection in Dynamic Query",
                                category="SQL Injection",
                                detection_method="ssh_sqli_audit",
                                severity="high",
                                confidence=8.5,
                                location=loc,
                                sanitized_evidence=f"Dynamic SQL query pattern: {snippet}",
                                remediation="Use prepared statements ($wpdb->prepare, PDO bindParam, or parameterized ORM queries).",
                                cwe_id="CWE-89",
                            )
                        )
                    logs.append(f"[{_ts()}] [SQLI] {directory}: {len(sqli_lines)} potential dynamic SQL query hit(s)")

                    # 4b. Full-Tree Malware & Webshell Analysis (including PHP inside uploads/)
                    mal_uploads_cmd = f"find {qdir} -path '*/uploads/*' -type f -name '*.php' 2>/dev/null | head -n 15 || true"
                    uploads_php = [p.strip() for p in ((await conn.run(mal_uploads_cmd, check=False)).stdout or "").splitlines() if p.strip()]
                    for up_file in uploads_php:
                        findings.append(
                            RawFinding(
                                rule_code="MAL-PHP-IN-UPLOADS",
                                title="Executable PHP File Found Inside Uploads Directory",
                                category="Malware Analysis",
                                detection_method="ssh_malware_audit",
                                severity="critical",
                                confidence=9.5,
                                location=f"{hostname}:{up_file}",
                                sanitized_evidence=f"PHP file '{up_file}' located in writable uploads directory (common webshell drop location).",
                                remediation="Inspect and remove unauthorized PHP files in uploads/ and disable PHP execution in uploads via Nginx/Apache.",
                                cwe_id="CWE-434",
                            )
                        )

                    mal_grep_cmd = (
                        f"grep -rnE --include='*.php' --include='*.js' --exclude-dir=vendor --exclude-dir=node_modules "
                        f"\"(eval\\s*\\(\\s*(base64_decode|gzinflate|str_rot13)|assert\\s*\\(\\s*\\$_(POST|GET|REQUEST)|shell_exec\\s*\\(\\s*\\$_|preg_replace\\s*\\(['\\\"][^'\\\"]*/e['\\\"])\" "
                        f"{qdir} 2>/dev/null | head -n 15 || true"
                    )
                    mal_hits_raw = [l.strip() for l in ((await conn.run(mal_grep_cmd, check=False)).stdout or "").splitlines() if l.strip()]
                    for mhit in mal_hits_raw[:10]:
                        parts = mhit.split(":", 2)
                        loc = f"{hostname}:{parts[0]}:{parts[1]}" if len(parts) >= 2 else f"{hostname}:{directory}"
                        snippet = parts[2].strip()[:140] if len(parts) >= 3 else mhit[:140]
                        findings.append(
                            RawFinding(
                                rule_code="MAL-WEBSHELL-SIG",
                                title="Obfuscated Webshell / Backdoor Pattern Detected",
                                category="Malware Analysis",
                                detection_method="ssh_malware_audit",
                                severity="critical",
                                confidence=9.5,
                                location=loc,
                                sanitized_evidence=f"Malware signature match: {snippet}",
                                remediation="Quarantine the file immediately, inspect access logs, rotate credentials, and restore clean source.",
                                cwe_id="CWE-506",
                            )
                        )
                    total_malware = len(uploads_php) + len(mal_hits_raw)
                    logs.append(f"[{_ts()}] [MALWARE] {directory}: {total_malware} suspicious indicator(s)")

                    # 4c. WordPress Deep Audit: Core Version, Plugins Inventory & Plugin/PHP Error Logs
                    wp_version: str | None = None
                    wp_plugins: list[WordPressPluginInfo] = []
                    plugin_errors: list[str] = []

                    if "WordPress" in frameworks:
                        logs.append(f"[{_ts()}] [WORDPRESS] Running WordPress core, plugin & error log audit on {directory}...")
                        ver_out = (
                            await conn.run(
                                f"grep -E \"^\\$wp_version\\s*=\" {shlex.quote(posixpath.join(directory, 'wp-includes/version.php'))} 2>/dev/null || true",
                                check=False,
                            )
                        ).stdout or ""
                        m_ver = re.search(r"['\"]([0-9]+\.[0-9]+(?:\.[0-9]+)?)['\"]", ver_out)
                        if m_ver:
                            wp_version = m_ver.group(1)

                        # Inventory installed plugins & versions
                        plug_dir = posixpath.join(directory, "wp-content/plugins")
                        plug_cmd = (
                            f"for d in {shlex.quote(plug_dir)}/*/; do "
                            f"name=$(basename \"$d\"); "
                            f"ver=$(grep -ihm1 'Version:' \"$d\"*.php 2>/dev/null | sed 's/.*Version:[[:space:]]*//i' | tr -d '\\r'); "
                            f"echo \"$name|$ver\"; done 2>/dev/null | head -n 40 || true"
                        )
                        plug_out = (await conn.run(plug_cmd, check=False)).stdout or ""
                        for pline in plug_out.splitlines():
                            if "|" not in pline:
                                continue
                            pname, pver = pline.split("|", 1)
                            pname = pname.strip()
                            if pname and pname != "*":
                                wp_plugins.append(
                                    WordPressPluginInfo(
                                        name=pname,
                                        version=pver.strip() or "unknown",
                                        directory=directory,
                                    )
                                )

                        # Inspect WordPress debug.log and PHP/web error logs for plugin fatal errors / warnings
                        err_cmd = (
                            f"grep -iE '(PHP Fatal error|PHP Warning|PHP Parse error|WordPress database error|wp-content/plugins/)' "
                            f"{shlex.quote(posixpath.join(directory, 'wp-content/debug.log'))} "
                            f"{shlex.quote(posixpath.join(directory, 'error_log'))} "
                            f"/var/log/nginx/error.log /var/log/apache2/error.log 2>/dev/null | tail -n 15 || true"
                        )
                        err_out = (await conn.run(err_cmd, check=False)).stdout or ""
                        plugin_errors = [e.strip()[:220] for e in err_out.splitlines() if e.strip()]
                        if plugin_errors:
                            findings.append(
                                RawFinding(
                                    rule_code="WP-PLUGIN-PHP-ERRORS",
                                    title=f"WordPress Plugin / PHP Errors Detected in Logs ({len(plugin_errors)} recent)",
                                    category="WordPress Security",
                                    detection_method="ssh_wp_audit",
                                    severity="medium",
                                    confidence=9.0,
                                    location=f"{hostname}:{directory}/wp-content/debug.log",
                                    sanitized_evidence=f"Latest error: {plugin_errors[-1][:180]}",
                                    remediation="Update or disable failing WordPress plugins, fix PHP compatibility issues, and disable WP_DEBUG_DISPLAY.",
                                    cwe_id="CWE-209",
                                )
                            )

                        # Check xmlrpc.php exposure & wp-config hardening
                        if "xmlrpc.php" in entries:
                            findings.append(
                                RawFinding(
                                    rule_code="WP-XMLRPC-ENABLED",
                                    title="WordPress xmlrpc.php Present (Brute-Force / DDoS Amplification Risk)",
                                    category="WordPress Security",
                                    detection_method="ssh_wp_audit",
                                    severity="low",
                                    confidence=8.5,
                                    location=f"{hostname}:{directory}/xmlrpc.php",
                                    sanitized_evidence="xmlrpc.php exists in WordPress web root.",
                                    remediation="Block access to /xmlrpc.php in Nginx/Apache unless Jetpack/XML-RPC is explicitly required.",
                                    cwe_id="CWE-307",
                                )
                            )

                    # 4d. .git Exposure & Sensitive Config (.env / wp-config.php) + Sampled SAST/Secrets
                    git_exposed = ".git" in entries
                    if git_exposed:
                        findings.append(
                            RawFinding(
                                rule_code="CODE-GIT-IN-WEBROOT",
                                title=f".git Repository Present Inside Web Directory ({directory})",
                                category="Cryptography / Configuration",
                                detection_method="ssh_codebase_audit",
                                severity="medium",
                                confidence=8.5,
                                location=f"{hostname}:{directory}/.git",
                                sanitized_evidence=f".git directory found inside {directory}.",
                                remediation="Block /.git in Nginx/Apache ('location ~ /\\.git { deny all; }') or deploy without .git.",
                                cwe_id="CWE-538",
                            )
                        )

                    sensitive_found: list[str] = []
                    env_secure = True
                    debug_disabled = True
                    secrets_clean = True

                    for sensitive_file in (".env", "wp-config.php", "config.php"):
                        if sensitive_file not in entries:
                            continue
                        sensitive_found.append(sensitive_file)
                        fpath = posixpath.join(directory, sensitive_file)
                        qfpath = shlex.quote(fpath)

                        mode = (await conn.run(f"stat -c '%a' {qfpath} 2>/dev/null || true", check=False)).stdout.strip()
                        if mode and len(mode) >= 3 and mode[-1] in {"4", "5", "6", "7"}:
                            env_secure = False
                            findings.append(
                                RawFinding(
                                    rule_code="SRV-SENSITIVE-WORLD-READABLE",
                                    title=f"Sensitive File {sensitive_file} Is World-Readable ({mode})",
                                    category="Server Hardening",
                                    detection_method="ssh_codebase_audit",
                                    severity="high",
                                    confidence=9.5,
                                    location=f"{hostname}:{fpath}",
                                    sanitized_evidence=f"File mode {mode} allows other local users to read {fpath}.",
                                    remediation=f"Restrict permissions immediately: chmod 640 {fpath}.",
                                    cwe_id="CWE-732",
                                )
                            )

                        content = (await conn.run(f"head -c 8192 {qfpath} 2>/dev/null || true", check=False)).stdout or ""
                        if content:
                            sec_f = secret_scanner.scan_text(content, location=f"{hostname}:{fpath}")
                            sast_f = sast_scanner.scan_code(content, filename=f"{hostname}:{fpath}")
                            if sec_f:
                                secrets_clean = False
                            if any(f.rule_code == "SAST-DEBUG-MODE" for f in sast_f):
                                debug_disabled = False
                            findings.extend(sec_f)
                            findings.extend(sast_f)

                    # Sampled deep SAST + Malware check on top 10 source files
                    scanned_count = 0
                    for src_file in code_files[:10]:
                        src_content = (
                            await conn.run(f"head -c 16384 {shlex.quote(src_file)} 2>/dev/null || true", check=False)
                        ).stdout or ""
                        if not src_content:
                            continue
                        scanned_count += 1
                        findings.extend(sast_scanner.scan_code(src_content, filename=f"{hostname}:{src_file}"))
                        secf = secret_scanner.scan_text(src_content, location=f"{hostname}:{src_file}")
                        if secf:
                            secrets_clean = False
                            findings.extend(secf)
                        _, _, mf = scan_malware_and_fim(filename=f"{hostname}:{src_file}", content=src_content)
                        if mf:
                            total_malware += len(mf)
                            findings.extend(mf)

                    checks = [
                        CodebaseSecurityCheck(
                            name="MySQL / SQL Injection Audit",
                            passed=len(sqli_lines) == 0,
                            detail="No dynamic SQL injection patterns flagged"
                            if len(sqli_lines) == 0
                            else f"{len(sqli_lines)} dynamic SQL query pattern(s) flagged",
                        ),
                        CodebaseSecurityCheck(
                            name="Malware & Webshell Analysis",
                            passed=total_malware == 0,
                            detail="No webshells or PHP-in-uploads detected"
                            if total_malware == 0
                            else f"{total_malware} suspicious malware indicator(s) found!",
                        ),
                        CodebaseSecurityCheck(
                            name="WordPress Plugins & Error Logs",
                            passed=len(plugin_errors) == 0,
                            detail=(
                                f"WP {wp_version or 'N/A'} • {len(wp_plugins)} plugin(s) • 0 fatal errors"
                                if "WordPress" in frameworks
                                else "Non-WordPress stack"
                            )
                            if len(plugin_errors) == 0
                            else f"{len(plugin_errors)} plugin/PHP error log entries found",
                        ),
                        CodebaseSecurityCheck(
                            name="Config Permissions (.env / wp-config)",
                            passed=env_secure,
                            detail="No world-readable config files"
                            if env_secure
                            else "World-readable sensitive config detected",
                        ),
                        CodebaseSecurityCheck(
                            name="Secrets & Debug Hygiene",
                            passed=secrets_clean and debug_disabled,
                            detail="Debug disabled & no hardcoded secrets flagged"
                            if (secrets_clean and debug_disabled)
                            else "Debug mode or hardcoded secret flagged (masked)",
                        ),
                        CodebaseSecurityCheck(
                            name=".git Directory Isolation",
                            passed=not git_exposed,
                            detail="No .git inside web directory"
                            if not git_exposed
                            else ".git folder present in web root",
                        ),
                    ]

                    discovered.append(
                        DiscoveredApp(
                            directory=directory,
                            domains=dir_to_domains.get(directory, []),
                            frameworks=frameworks,
                            sensitive_files=sensitive_found,
                            source_files_scanned=scanned_count,
                            file_summary=file_summary,
                            wp_version=wp_version,
                            wp_plugins=wp_plugins,
                            plugin_error_lines=plugin_errors,
                            security_checks=checks,
                        )
                    )

                # Category summary counts
                cat_summary: dict[str, int] = {}
                for f in findings:
                    cat_summary[f.category] = cat_summary.get(f.category, 0) + 1

                logs.append(
                    f"[{_ts()}] [DONE] Full server cybersecurity audit finished: {len(discovered)} codebase(s), "
                    f"{len(all_domains)} domain(s), {len(findings)} finding(s). Closing SSH session."
                )

                return SshAuditResult(
                    connected=True,
                    host_key_fingerprint=fingerprint,
                    ssh_user=whoami or username,
                    is_root=is_root,
                    os_info=os_info or "Linux",
                    web_server_detected=web_server_detected,
                    open_ports=open_ports,
                    discovered_domains=all_domains,
                    discovered_apps=discovered,
                    vhosts=vhosts[:30],
                    findings=findings,
                    category_summary=cat_summary,
                    logs=logs,
                )
        except Exception as exc:
            logs.append(f"[{_ts()}] [ERROR] SSH connection failed: {exc}")
            return SshAuditResult(
                connected=False,
                logs=logs,
                error=f"SSH connection failed: {exc}",
            )
