import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  ArrowUpRight,
  Bell,
  BookOpen,
  Box,
  Briefcase,
  Bug,
  Building2,
  Calculator,
  CalendarClock,
  ClipboardCheck,
  Code2,
  Crosshair,
  Database,
  FileBarChart2,
  FileWarning,
  Flame,
  GitBranch,
  GitPullRequest,
  Globe,
  Globe2,
  KeyRound,
  KeySquare,
  Layers,
  LayoutDashboard,
  Lock,
  LogOut,
  MailCheck,
  Radar,
  Scale,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Webhook,
  Wrench,
} from "lucide-react";
import { api } from "./lib/api";
import { useAuthStore } from "./store/authStore";
import { AuthGate } from "./components/AuthGate";
import {
  ApiSecurityView,
  MalwareFimView,
  RulesCalculatorView,
  SchedulerView,
  SslDnsView,
} from "./components/AdvancedViews";
import {
  AlertsWebhooksView,
  ComplianceView,
  ReconPortsView,
} from "./components/EnterpriseViews";
import {
  CryptoAuthLabView,
  IncidentResponseView,
  ThreatIntelLogsView,
  WafFirewallView,
} from "./components/SecOpsViews";
import {
  AttackSurfaceView,
  GitRepoScannerView,
} from "./components/AttackSurfaceGitViews";
import {
  CicdGatesView,
  DockerCloudView,
  EmailSecurityView,
  RemediationHubView,
} from "./components/CloudSecViews";
import {
  CisoCommandDeskView,
  PolicyGovernanceView,
  RiskRegisterView,
  VendorComplianceView,
} from "./components/CisoOfficerViews";
import {
  CvssFindingLabView,
  PassiveReconLabView,
  PentestEngagementsView,
} from "./components/PentestLabViews";
import {
  CmsWebView,
  DatabaseView,
  ReportsView,
  ServersView,
  SettingsView,
  SourceCodeView,
  ThreatsView,
  WebsitesView,
} from "./components/ModuleViews";

type NavKey =
  | "overview"
  | "ciso_desk"
  | "risk_register"
  | "policy_governance"
  | "vendor_compliance"
  | "pentest_engagements"
  | "passive_recon"
  | "cvss_lab"
  | "websites"
  | "servers"
  | "source_code"
  | "git_repo"
  | "database"
  | "cms_web"
  | "ssl_dns"
  | "attack_surface"
  | "recon_ports"
  | "malware_fim"
  | "api_security"
  | "waf_firewall"
  | "threat_intel"
  | "crypto_lab"
  | "threats"
  | "remediation_hub"
  | "incidents"
  | "compliance"
  | "docker_cloud"
  | "email_security"
  | "cicd_gates"
  | "scheduler"
  | "rules"
  | "alerts"
  | "reports"
  | "settings";

interface NavItem {
  key: NavKey;
  group: string;
  label: string;
  title: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  // Command Center
  {
    key: "overview",
    group: "Command Center",
    label: "Overview",
    title: "Security Posture Overview",
    subtitle: "Live exposure score, severity distribution, and rapid security actions",
    icon: LayoutDashboard,
  },
  {
    key: "threats",
    group: "Command Center",
    label: "Findings & Triage",
    title: "Vulnerability Findings Triage",
    subtitle: "Prioritized vulnerabilities, remediation lifecycle, and security events",
    icon: ShieldAlert,
  },
  {
    key: "remediation_hub",
    group: "Command Center",
    label: "Remediation Hub",
    title: "Prioritized Remediation & Code Fixes",
    subtitle: "Before/after secure code & config fixes ranked by business priority",
    icon: Wrench,
  },
  {
    key: "compliance",
    group: "Command Center",
    label: "OWASP Compliance",
    title: "OWASP Top 10 & ASVS Compliance",
    subtitle: "Live mapping of open findings against OWASP security controls",
    icon: ClipboardCheck,
  },
  {
    key: "reports",
    group: "Command Center",
    label: "Reports & Exports",
    title: "Executive & Technical Reports",
    subtitle: "Export JSON, Markdown, CSV, or print PDF security reports",
    icon: FileBarChart2,
  },

  // CISO & Officer Ops
  {
    key: "ciso_desk",
    group: "CISO & Officer Ops",
    label: "CISO Command Desk",
    title: "Cyber Security Officer Command Desk",
    subtitle: "Daily officer briefing, remediation SLA tracker, shift checklists & board briefs",
    icon: Briefcase,
  },
  {
    key: "risk_register",
    group: "CISO & Officer Ops",
    label: "Risk Register & Waivers",
    title: "Enterprise Risk Register & Waivers",
    subtitle: "5x5 residual risk matrix, finding-to-risk sync, and formal exception approvals",
    icon: Scale,
  },
  {
    key: "policy_governance",
    group: "CISO & Officer Ops",
    label: "Security Policies",
    title: "Security Policy & Control Governance",
    subtitle: "Author, publish, and track ISO 27001 / SOC 2 / NIST corporate policies",
    icon: BookOpen,
  },
  {
    key: "vendor_compliance",
    group: "CISO & Officer Ops",
    label: "Vendor Risk & Audits",
    title: "Third-Party Vendor Risk & Audit Readiness",
    subtitle: "TPRM vendor risk scoring and ISO 27001 / SOC 2 / NIST / PCI / GDPR readiness",
    icon: Building2,
  },

  // Ethical Hacking & Pentest
  {
    key: "pentest_engagements",
    group: "Ethical Hacking & Pentest",
    label: "Pentest & WSTG v4.2",
    title: "Pentest Engagements & OWASP WSTG v4.2",
    subtitle: "Rules of Engagement, 16-control WSTG checklist, and Markdown pentest reports",
    icon: Crosshair,
  },
  {
    key: "passive_recon",
    group: "Ethical Hacking & Pentest",
    label: "Recon & CSP Auditor",
    title: "Passive Surface, WAF & CSP Auditor",
    subtitle: "Non-destructive WAF/CDN fingerprinting, cookie/CORS checks, and CSP hardener",
    icon: Shield,
  },
  {
    key: "cvss_lab",
    group: "Ethical Hacking & Pentest",
    label: "CVSS v3.1 & Findings",
    title: "CVSS v3.1 Calculator & Finding Logger",
    subtitle: "Official FIRST.org CVSS v3.1 scoring with direct finding logging to triage",
    icon: Calculator,
  },

  // Assets & Surface
  {
    key: "websites",
    group: "Assets & Surface",
    label: "Websites",
    title: "Websites, Passive Scans & Exposure",
    subtitle: "Domain verification, batch passive HTTP/TLS scans, and sensitive file probes",
    icon: Globe,
  },
  {
    key: "servers",
    group: "Assets & Surface",
    label: "Servers & SSH",
    title: "Servers, Live SSH & Hardening",
    subtitle: "Encrypted AsyncSSH domain discovery, codebase audits, WordPress & logs",
    icon: Server,
  },
  {
    key: "attack_surface",
    group: "Assets & Surface",
    label: "Attack Surface",
    title: "Attack Surface & Subdomains",
    subtitle: "Certificate Transparency (crt.sh) and live DNS subdomain enumeration",
    icon: Globe2,
  },
  {
    key: "recon_ports",
    group: "Assets & Surface",
    label: "Recon & Ports",
    title: "Port Exposure & Fingerprinting",
    subtitle: "Safe TCP port checks, technology stack detection, and security.txt",
    icon: Radar,
  },

  // Code & AppSec
  {
    key: "source_code",
    group: "Code & AppSec",
    label: "Source Code",
    title: "SAST, Dependency SCA & Secrets",
    subtitle: "Multi-language SQLi/XSS/CMD analysis, SBOM scanner, and .env entropy audit",
    icon: Code2,
  },
  {
    key: "git_repo",
    group: "Code & AppSec",
    label: "Git Repo Scanner",
    title: "Git Repository Security Scanner",
    subtitle: "Read-only shallow clone SAST, secrets, malware, and dependency audit",
    icon: GitBranch,
  },
  {
    key: "docker_cloud",
    group: "Code & AppSec",
    label: "Docker & Cloud",
    title: "Docker & Container Security Auditor",
    subtitle: "Audit Dockerfiles and Compose manifests for root users, secrets, and escapes",
    icon: Box,
  },
  {
    key: "database",
    group: "Code & AppSec",
    label: "Database",
    title: "Database Security Audits",
    subtitle: "Read-only metadata audits for MySQL, MariaDB, and PostgreSQL",
    icon: Database,
  },
  {
    key: "cms_web",
    group: "Code & AppSec",
    label: "CMS & Plugins",
    title: "CMS & Software Components (SCA)",
    subtitle: "WordPress, WooCommerce, Laravel, and plugin vulnerability tracking",
    icon: Layers,
  },
  {
    key: "api_security",
    group: "Code & AppSec",
    label: "API Security",
    title: "Passive API & CORS Auditor",
    subtitle: "CORS reflection, Cache-Control, and stack-trace leak detection",
    icon: Webhook,
  },

  // Threat & Defense
  {
    key: "malware_fim",
    group: "Threat & Defense",
    label: "Malware & FIM",
    title: "Malware Hunting & File Integrity (FIM)",
    subtitle: "YARA-style webshell detection, live SSH hunts, and SHA-256 baseline vault",
    icon: Bug,
  },
  {
    key: "threat_intel",
    group: "Threat & Defense",
    label: "Log Anomaly Intel",
    title: "Threat Intel & Log Anomaly Analyzer",
    subtitle: "Detect SQLi/XSS/LFI probes, brute-force IPs, and automated scanners",
    icon: FileWarning,
  },
  {
    key: "ssl_dns",
    group: "Threat & Defense",
    label: "SSL & DNS",
    title: "SSL/TLS Certificates & DNS Security",
    subtitle: "Live TLS handshake, expiry tracking, SPF, DMARC, and CAA records",
    icon: KeyRound,
  },
  {
    key: "email_security",
    group: "Threat & Defense",
    label: "Email Security",
    title: "Email Security & Spoofing Auditor",
    subtitle: "Deep SPF, DMARC policy, DKIM selector probing, MX & MTA-STS grading",
    icon: MailCheck,
  },
  {
    key: "waf_firewall",
    group: "Threat & Defense",
    label: "WAF & Firewall",
    title: "WAF, Firewall & Hardening Generator",
    subtitle: "Generate Nginx, Apache, UFW, Fail2ban, and strict CSP rules",
    icon: Shield,
  },
  {
    key: "crypto_lab",
    group: "Threat & Defense",
    label: "Crypto & Auth Lab",
    title: "JWT & Password Entropy Lab",
    subtitle: "Inspect JWT claims/alg:none flaws and audit password strength",
    icon: KeySquare,
  },
  {
    key: "incidents",
    group: "Threat & Defense",
    label: "Incident Response",
    title: "Incident Response & Playbooks",
    subtitle: "Track containment lifecycle and execute SecOps playbooks",
    icon: Flame,
  },

  // Automation & Admin
  {
    key: "scheduler",
    group: "Automation & Admin",
    label: "Scheduler",
    title: "Recurring Scan Scheduler",
    subtitle: "Automate daily, weekly, or hourly non-destructive checks",
    icon: CalendarClock,
  },
  {
    key: "cicd_gates",
    group: "Automation & Admin",
    label: "CI/CD Gates",
    title: "CI/CD Deployment Security Gates",
    subtitle: "Live PASS/BLOCKED policy evaluation and GitHub Actions / GitLab CI YAML",
    icon: GitPullRequest,
  },
  {
    key: "rules",
    group: "Automation & Admin",
    label: "Rules & Risk",
    title: "OWASP ASVS Rules & Priority Model",
    subtitle: "Manage detection rules and calibrate P = 0.5V + 0.2E + 0.2A + 0.1C",
    icon: Sliders,
  },
  {
    key: "alerts",
    group: "Automation & Admin",
    label: "Alerts & Webhooks",
    title: "Slack, Discord & Webhook Alerts",
    subtitle: "Configure real-time notifications for Critical and High findings",
    icon: Bell,
  },
  {
    key: "settings",
    group: "Automation & Admin",
    label: "Team & Settings",
    title: "Team RBAC, MFA & Audit Trail",
    subtitle: "Manage workspace members, TOTP MFA, and redacted audit logs",
    icon: Settings,
  },
];

const GROUP_ORDER = [
  "Command Center",
  "CISO & Officer Ops",
  "Ethical Hacking & Pentest",
  "Assets & Surface",
  "Code & AppSec",
  "Threat & Defense",
  "Automation & Admin",
];

function ScoreRing({ score }: { score: number }) {
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const visualPct = clamped === 0 ? 4 : clamped;
  const offset = circumference - (visualPct / 100) * circumference;
  const stroke =
    clamped >= 80 ? "#34d399" : clamped >= 50 ? "#fbbf24" : "#f87171";
  const statusLabel =
    clamped >= 80 ? "Healthy" : clamped >= 50 ? "Moderate" : "Critical";

  return (
    <div className="relative w-28 h-28 flex items-center justify-center shrink-0">
      <svg className="w-28 h-28 -rotate-90" viewBox="0 0 100 100">
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="rgba(255,255,255,0.04)"
          stroke="rgba(255,255,255,0.16)"
          strokeWidth="8"
        />
        <circle
          cx="50"
          cy="50"
          r={radius}
          fill="none"
          stroke={stroke}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: "stroke-dashoffset 600ms ease" }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-extrabold text-white leading-none">{clamped}</span>
        <span className="text-[10px] font-semibold uppercase tracking-wider mt-1" style={{ color: stroke }}>
          {statusLabel}
        </span>
      </div>
    </div>
  );
}

export function App() {
  const [activeNav, setActiveNav] = useState<NavKey>("overview");
  const [navSearch, setNavSearch] = useState("");
  const { token, activeOrgId, user, organizations, logout } = useAuthStore();

  const { data: overview } = useQuery({
    queryKey: ["overview", activeOrgId],
    queryFn: () => api.getOverview(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  if (!token || !user || !activeOrgId) {
    return <AuthGate />;
  }

  const activeItem = NAV_ITEMS.find((i) => i.key === activeNav)!;
  const sev = overview?.findings_by_severity ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const totalOpen = sev.critical + sev.high + sev.medium + sev.low;
  const maxFinding = Math.max(1, sev.critical, sev.high, sev.medium, sev.low);

  const severityRows = [
    { label: "Critical", value: sev.critical, bar: "from-red-500 to-rose-600", badge: "bg-red-50 text-red-700 border-red-200" },
    { label: "High", value: sev.high, bar: "from-amber-500 to-orange-600", badge: "bg-amber-50 text-amber-700 border-amber-200" },
    { label: "Medium", value: sev.medium, bar: "from-sky-500 to-blue-600", badge: "bg-blue-50 text-blue-700 border-blue-200" },
    { label: "Low", value: sev.low, bar: "from-teal-500 to-emerald-600", badge: "bg-teal-50 text-teal-700 border-teal-200" },
  ];

  const filteredNav = NAV_ITEMS.filter(
    (item) =>
      !navSearch.trim() ||
      item.label.toLowerCase().includes(navSearch.toLowerCase()) ||
      item.group.toLowerCase().includes(navSearch.toLowerCase()),
  );

  return (
    <div className="min-h-screen flex bg-[#f4f7fb]">
      {/* Executive Grouped Dark Sidebar */}
      <aside className="w-72 bg-gradient-to-b from-[#07111f] via-[#0b1b30] to-[#081526] text-slate-200 flex flex-col shrink-0 h-screen sticky top-0 border-r border-white/10 shadow-xl">
        <div className="px-5 py-4 flex items-center gap-3 border-b border-white/10">
          <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-teal-400/25 to-emerald-500/10 border border-teal-400/40 flex items-center justify-center shadow-inner">
            <ShieldCheck className="w-5 h-5 text-teal-300" />
          </div>
          <div className="min-w-0">
            <div className="font-extrabold text-white tracking-tight text-base leading-none">
              SecureScan
            </div>
            <div className="text-[10px] text-teal-300/80 mt-1 uppercase tracking-[0.18em] font-semibold">
              Nubicus SecOps
            </div>
          </div>
        </div>

        {/* Quick Module Search */}
        <div className="px-3.5 pt-3 pb-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={navSearch}
              onChange={(e) => setNavSearch(e.target.value)}
              placeholder="Jump to module..."
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-white/5 border border-white/10 text-xs text-slate-100 placeholder:text-slate-400 focus:bg-white/10 focus:border-teal-400/50"
            />
          </div>
        </div>

        {/* Grouped Navigation */}
        <nav className="flex-1 overflow-y-auto px-3 py-2 space-y-4">
          {GROUP_ORDER.map((group) => {
            const items = filteredNav.filter((i) => i.group === group);
            if (items.length === 0) return null;
            return (
              <div key={group} className="space-y-0.5">
                <div className="px-3 pb-1 text-[10px] font-bold uppercase tracking-[0.14em] text-slate-400/80">
                  {group}
                </div>
                {items.map(({ key, label, icon: Icon }) => {
                  const active = activeNav === key;
                  return (
                    <button
                      key={key}
                      onClick={() => setActiveNav(key)}
                      className={`w-full relative flex items-center gap-2.5 px-3 py-2 rounded-lg text-[13px] font-medium transition-all ${
                        active
                          ? "bg-gradient-to-r from-teal-500/20 to-teal-500/5 text-white border border-teal-400/30 shadow-xs"
                          : "text-slate-300/90 hover:bg-white/5 hover:text-white border border-transparent"
                      }`}
                    >
                      {active && (
                        <span className="absolute left-0 top-1.5 bottom-1.5 w-1 rounded-r-full bg-teal-400" />
                      )}
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          active ? "text-teal-300" : "text-slate-400"
                        }`}
                      />
                      <span className="truncate">{label}</span>
                    </button>
                  );
                })}
              </div>
            );
          })}
        </nav>

        {/* User & Mode Footer */}
        <div className="p-3.5 border-t border-white/10 bg-black/20 space-y-2.5">
          <div className="flex items-center gap-2 text-[11px] text-teal-300 font-medium">
            <Lock className="w-3.5 h-3.5 shrink-0" />
            <span>Passive Non-Destructive Mode</span>
          </div>
          <div className="flex items-center justify-between gap-2 pt-1">
            <div className="min-w-0">
              <div className="text-xs font-semibold text-white truncate">{user.full_name}</div>
              <div className="text-[11px] text-slate-400 truncate">{user.email}</div>
            </div>
            <button
              onClick={logout}
              title="Sign out"
              className="p-2 rounded-lg bg-white/5 hover:bg-red-500/20 text-slate-300 hover:text-red-200 border border-white/10 shrink-0"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 flex flex-col min-w-0">
        {/* Sticky Glassmorphic Header */}
        <header className="h-16 sticky top-0 z-20 bg-white/85 backdrop-blur-md border-b border-slate-200/80 px-8 flex items-center justify-between shrink-0">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-md bg-slate-100 text-slate-600">
                {activeItem.group}
              </span>
              <h1 className="text-lg font-bold text-[#081221] truncate">{activeItem.title}</h1>
            </div>
            <p className="text-xs text-slate-500 truncate mt-0.5">{activeItem.subtitle}</p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <span className="hidden sm:inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-800 border border-emerald-200/80">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
              {organizations[0]?.name ?? "Workspace"}
            </span>
          </div>
        </header>

        <div className="p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-6">
          {activeNav === "overview" && (
            <>
              {/* Hero Posture Banner (guaranteed dark navy surface + separate grid overlay) */}
              <div className="relative overflow-hidden rounded-2xl bg-[#091526] bg-gradient-to-r from-[#081221] via-[#0e2440] to-[#0a2f3d] p-7 text-white shadow-xl shadow-slate-900/15 border border-slate-800">
                <div className="absolute inset-0 cyber-grid-overlay pointer-events-none" />
                <div className="absolute -right-12 -top-12 w-64 h-64 bg-teal-400/20 rounded-full blur-3xl pointer-events-none" />
                <div className="relative z-10 flex flex-col md:flex-row md:items-center justify-between gap-6">
                  <div className="flex items-center gap-6">
                    <ScoreRing score={overview?.priority_score ?? 100} />
                    <div className="space-y-1.5">
                      <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-teal-400/15 border border-teal-400/35 text-teal-200 text-[11px] font-semibold">
                        <Activity className="w-3 h-3" /> Live Security Posture
                      </div>
                      <h2 className="text-2xl font-extrabold tracking-tight text-white">
                        {organizations[0]?.name ?? "Nubicus Security Workspace"}
                      </h2>
                      <p className="text-xs text-slate-200/90 max-w-lg leading-relaxed">
                        Tracking <strong className="text-white">{overview?.websites_count ?? 0}</strong> website(s) (
                        {overview?.verified_websites_count ?? 0} verified),{" "}
                        <strong className="text-white">{overview?.servers_count ?? 0}</strong> server(s), and{" "}
                        <strong className="text-white">{totalOpen}</strong> open security finding(s).
                      </p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2.5">
                    <button
                      onClick={() => setActiveNav("servers")}
                      className="px-4 py-2.5 rounded-xl bg-teal-400 hover:bg-teal-300 text-[#07111f] text-xs font-bold shadow-md shadow-teal-950/40 inline-flex items-center gap-1.5"
                    >
                      <Server className="w-4 h-4" /> Run SSH Audit
                    </button>
                    <button
                      onClick={() => setActiveNav("websites")}
                      className="px-4 py-2.5 rounded-xl bg-white/15 hover:bg-white/25 text-white border border-white/25 text-xs font-semibold inline-flex items-center gap-1.5"
                    >
                      <Globe className="w-4 h-4 text-teal-300" /> Scan Websites
                    </button>
                  </div>
                </div>
              </div>

              {/* KPI Metric Cards */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                {[
                  {
                    label: "Tracked Websites",
                    value: overview?.websites_count ?? 0,
                    sub: `${overview?.verified_websites_count ?? 0} verified • ${overview?.servers_count ?? 0} servers`,
                    icon: Globe,
                    accent: "bg-sky-50 text-sky-600 border-sky-200/70",
                    topBar: "border-t-sky-500",
                    numColor: "text-[#081221]",
                  },
                  {
                    label: "Critical Exposure",
                    value: sev.critical,
                    sub: "Immediate remediation required",
                    icon: ShieldAlert,
                    accent: "bg-red-50 text-red-600 border-red-200/70",
                    topBar: "border-t-red-500",
                    numColor: "text-red-700",
                  },
                  {
                    label: "High Risk Findings",
                    value: sev.high,
                    sub: "Prioritized for sprint triage",
                    icon: Flame,
                    accent: "bg-amber-50 text-amber-600 border-amber-200/70",
                    topBar: "border-t-amber-500",
                    numColor: "text-amber-700",
                  },
                  {
                    label: "Medium & Low",
                    value: sev.medium + sev.low,
                    sub: `${sev.medium} medium • ${sev.low} low`,
                    icon: ShieldCheck,
                    accent: "bg-emerald-50 text-emerald-600 border-emerald-200/70",
                    topBar: "border-t-emerald-500",
                    numColor: "text-emerald-700",
                  },
                ].map((card) => (
                  <div
                    key={card.label}
                    className={`bg-white rounded-2xl border border-slate-200/90 border-t-4 ${card.topBar} p-5 shadow-xs hover:shadow-md transition-all`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-600">{card.label}</span>
                      <div className={`w-8 h-8 rounded-lg border flex items-center justify-center ${card.accent}`}>
                        <card.icon className="w-4 h-4" />
                      </div>
                    </div>
                    <div className={`mt-3 text-3xl font-extrabold tracking-tight ${card.numColor}`}>
                      {card.value}
                    </div>
                    <div className="mt-1 text-xs text-slate-500">{card.sub}</div>
                  </div>
                ))}
              </div>

              {/* Severity Distribution + Quick Launchpad */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-7 bg-white rounded-2xl border border-slate-200/80 p-6 shadow-xs space-y-5">
                  <div className="flex items-center justify-between">
                    <div>
                      <h2 className="text-base font-bold text-[#081221]">
                        Open Findings by Severity
                      </h2>
                      <p className="text-xs text-slate-500">
                        Live deduplicated vulnerability distribution across all engines
                      </p>
                    </div>
                    <button
                      onClick={() => setActiveNav("threats")}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-[#081221] hover:text-white text-xs font-semibold text-slate-700"
                    >
                      Open Triage <ArrowUpRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="space-y-4">
                    {severityRows.map((row) => (
                      <div key={row.label} className="space-y-1.5">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-semibold text-slate-700">{row.label}</span>
                          <span className={`px-2 py-0.5 rounded-full border font-mono font-bold ${row.badge}`}>
                            {row.value}
                          </span>
                        </div>
                        <div className="bg-slate-100 rounded-full h-2.5 overflow-hidden">
                          <div
                            className={`h-full rounded-full bg-gradient-to-r ${row.bar}`}
                            style={{
                              width: `${row.value === 0 ? 0 : Math.max(4, Math.round((row.value / maxFinding) * 100))}%`,
                            }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="lg:col-span-5 bg-white rounded-2xl border border-slate-200/80 p-6 shadow-xs space-y-4">
                  <div>
                    <h2 className="text-base font-bold text-[#081221]">Security Launchpad</h2>
                    <p className="text-xs text-slate-500">Jump straight into active defensive audits</p>
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs">
                    {[
                      { key: "servers", label: "Direct SSH Audit", desc: "Domains, SQLi & WP", icon: Server },
                      { key: "malware_fim", label: "Malware & FIM", desc: "YARA & SHA-256", icon: Bug },
                      { key: "attack_surface", label: "Attack Surface", desc: "Subdomains & CT", icon: Globe2 },
                      { key: "git_repo", label: "Git Repo Scan", desc: "SAST & Secrets", icon: GitBranch },
                      { key: "waf_firewall", label: "WAF & Firewall", desc: "Nginx & UFW rules", icon: Shield },
                      { key: "compliance", label: "OWASP Top 10", desc: "Live scorecard", icon: ClipboardCheck },
                    ].map((act) => (
                      <button
                        key={act.key}
                        type="button"
                        onClick={() => setActiveNav(act.key as NavKey)}
                        className="group p-3.5 rounded-xl border border-slate-200/90 bg-slate-50/70 hover:bg-[#081221] hover:border-[#081221] text-left transition-all"
                      >
                        <act.icon className="w-4 h-4 text-teal-600 group-hover:text-teal-300 mb-2" />
                        <div className="font-bold text-[#081221] group-hover:text-white">
                          {act.label}
                        </div>
                        <div className="text-[11px] text-slate-500 group-hover:text-slate-300 mt-0.5">
                          {act.desc}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}

          {activeNav === "ciso_desk" && (
            <CisoCommandDeskView orgId={activeOrgId} onNavigate={setActiveNav} />
          )}
          {activeNav === "risk_register" && <RiskRegisterView orgId={activeOrgId} />}
          {activeNav === "policy_governance" && <PolicyGovernanceView orgId={activeOrgId} />}
          {activeNav === "vendor_compliance" && <VendorComplianceView orgId={activeOrgId} />}
          {activeNav === "pentest_engagements" && <PentestEngagementsView orgId={activeOrgId} />}
          {activeNav === "passive_recon" && <PassiveReconLabView orgId={activeOrgId} />}
          {activeNav === "cvss_lab" && <CvssFindingLabView orgId={activeOrgId} />}
          {activeNav === "websites" && <WebsitesView />}
          {activeNav === "servers" && <ServersView />}
          {activeNav === "source_code" && <SourceCodeView />}
          {activeNav === "git_repo" && <GitRepoScannerView />}
          {activeNav === "docker_cloud" && <DockerCloudView />}
          {activeNav === "database" && <DatabaseView />}
          {activeNav === "cms_web" && <CmsWebView />}
          {activeNav === "ssl_dns" && <SslDnsView />}
          {activeNav === "email_security" && <EmailSecurityView />}
          {activeNav === "attack_surface" && <AttackSurfaceView />}
          {activeNav === "recon_ports" && <ReconPortsView />}
          {activeNav === "malware_fim" && <MalwareFimView />}
          {activeNav === "api_security" && <ApiSecurityView />}
          {activeNav === "waf_firewall" && <WafFirewallView />}
          {activeNav === "threat_intel" && <ThreatIntelLogsView />}
          {activeNav === "crypto_lab" && <CryptoAuthLabView />}
          {activeNav === "threats" && <ThreatsView />}
          {activeNav === "remediation_hub" && <RemediationHubView />}
          {activeNav === "incidents" && <IncidentResponseView />}
          {activeNav === "compliance" && <ComplianceView />}
          {activeNav === "scheduler" && <SchedulerView />}
          {activeNav === "cicd_gates" && <CicdGatesView />}
          {activeNav === "rules" && <RulesCalculatorView />}
          {activeNav === "alerts" && <AlertsWebhooksView />}
          {activeNav === "reports" && <ReportsView />}
          {activeNav === "settings" && <SettingsView />}
        </div>
      </main>
    </div>
  );
}

export default App;
