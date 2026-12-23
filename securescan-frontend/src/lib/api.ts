import { useAuthStore } from "../store/authStore";

const API_BASE = import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000/api/v1";

export interface DashboardOverview {
  websites_count: number;
  verified_websites_count: number;
  servers_count: number;
  priority_score: number;
  findings_by_severity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

export interface WebsiteItem {
  id: string;
  domain: string;
  base_url: string;
  detected_framework: string | null;
  verification_status: string;
  asset_exposure: number;
  business_criticality: number;
  challenge_token?: string | null;
}

export interface ServerItem {
  id: string;
  name: string;
  hostname: string;
  ssh_port: number;
  os_family: string | null;
  web_server: string | null;
  status: string;
}

export interface FindingItem {
  id: string;
  website_id?: string | null;
  title: string;
  category: string;
  cwe_id: string | null;
  detection_method: string;
  location: string | null;
  cvss_score?: number | null;
  priority_score: number;
  severity: string;
  confidence: number;
  status: string;
  sanitized_evidence: string | null;
  remediation: string | null;
}

export interface ComponentItem {
  id: string;
  component_type: string;
  name: string;
  installed_version: string;
  patched_version: string | null;
  is_vulnerable: boolean;
  advisory_ref: string | null;
}

export interface ScanRunItem {
  id: string;
  correlation_id: string;
  status: string;
  profile?: string | null;
  started_at: string | null;
  completed_at: string | null;
  coverage_notes: string | null;
  findings_count?: number;
}

export interface SecurityEventItem {
  id: string;
  event_type: string;
  severity: string;
  summary: string;
  redacted_payload: string | null;
  created_at: string;
}

export interface AuditLogItem {
  id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  details_redacted: string | null;
  created_at: string;
}

export interface MemberItem {
  user_id: string;
  email: string;
  full_name: string;
  role: string;
}

export interface ExecutiveReport {
  generated_at: string;
  overview: DashboardOverview;
  total_scans: number;
  vulnerable_components: number;
  open_findings: number;
  remediated_findings: number;
  recent_events_count: number;
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null,
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    if (res.status === 401 && token) {
      useAuthStore
        .getState()
        .expireSession("Your session expired or was invalidated. Please sign in again.");
    }
    throw new Error(body.detail || `Request failed (${res.status})`);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const api = {
  // Auth
  register: (payload: {
    email: string;
    full_name: string;
    password: string;
    organization_name: string;
  }) => apiFetch<any>("/auth/register", { method: "POST", body: JSON.stringify(payload) }),

  login: (payload: { email: string; password: string; mfa_code?: string }) =>
    apiFetch<any>("/auth/login", { method: "POST", body: JSON.stringify(payload) }),

  sendEmailMfaCode: (payload: { email: string; password: string }) =>
    apiFetch<{ sent: boolean; delivery_mode: string; message: string; dev_code?: string | null }>(
      "/auth/mfa/email/send",
      { method: "POST", body: JSON.stringify(payload) },
    ),

  mfaSetup: (token: string) =>
    apiFetch<{ secret: string; provisioning_uri: string }>("/auth/mfa/setup", { method: "POST" }, token),

  mfaEnable: (code: string, token: string) =>
    apiFetch<any>("/auth/mfa/enable", { method: "POST", body: JSON.stringify({ code }) }, token),

  // Overview & Reports
  getOverview: (orgId: string, token: string) =>
    apiFetch<DashboardOverview>(`/organizations/${orgId}/dashboard/overview`, {}, token),

  getExecutiveReport: (orgId: string, token: string) =>
    apiFetch<ExecutiveReport>(`/organizations/${orgId}/reports/summary`, {}, token),

  // Websites
  listWebsites: (orgId: string, token: string) =>
    apiFetch<WebsiteItem[]>(`/organizations/${orgId}/websites`, {}, token),

  createWebsite: (
    orgId: string,
    payload: { domain: string; base_url: string; detected_framework?: string },
    token: string,
  ) =>
    apiFetch<WebsiteItem>(
      `/organizations/${orgId}/websites`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  verifyWebsite: (orgId: string, websiteId: string, token: string) =>
    apiFetch<WebsiteItem>(
      `/organizations/${orgId}/websites/${websiteId}/verify`,
      { method: "POST" },
      token,
    ),

  bulkCreateWebsites: (
    orgId: string,
    payload: { domains: { domain: string; base_url?: string; detected_framework?: string }[]; auto_verify: boolean },
    token: string,
  ) =>
    apiFetch<{ created: number; already_tracked: number; websites: WebsiteItem[] }>(
      `/organizations/${orgId}/websites/bulk`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  deleteWebsite: (orgId: string, websiteId: string, token: string) =>
    apiFetch<void>(`/organizations/${orgId}/websites/${websiteId}`, { method: "DELETE" }, token),

  runExposureAudit: (orgId: string, websiteId: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/websites/${websiteId}/exposure-audit`,
      { method: "POST" },
      token,
    ),

  // Servers
  listServers: (orgId: string, token: string) =>
    apiFetch<ServerItem[]>(`/organizations/${orgId}/servers`, {}, token),

  createServer: (
    orgId: string,
    payload: { name: string; hostname: string; ssh_port: number; os_family: string; web_server: string },
    token: string,
  ) =>
    apiFetch<ServerItem>(
      `/organizations/${orgId}/servers`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  auditServer: (
    orgId: string,
    serverId: string,
    payload: {
      root_ssh_enabled: boolean;
      password_auth_enabled: boolean;
      firewall_active: boolean;
      unattended_upgrades: boolean;
    },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/servers/${serverId}/audit`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  runQuickSshAudit: (
    orgId: string,
    payload: {
      ssh_target: string;
      auth_method: "password" | "key";
      password?: string;
      private_key?: string;
      authorized_directories: string[];
      expected_host_fingerprint?: string;
    },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/servers/ssh-quick-audit`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  runSshLogCheck: (
    orgId: string,
    payload: { ssh_target: string; auth_method: "password" | "key"; password?: string; private_key?: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/servers/ssh-log-check`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  deleteServer: (orgId: string, serverId: string, token: string) =>
    apiFetch<void>(`/organizations/${orgId}/servers/${serverId}`, { method: "DELETE" }, token),

  runSshAudit: (
    orgId: string,
    serverId: string,
    payload: {
      username: string;
      auth_method: "key" | "password";
      private_key?: string;
      password?: string;
      authorized_directories: string[];
      expected_host_fingerprint?: string;
    },
    token: string,
  ) =>
    apiFetch<{
      connected: boolean;
      host_key_fingerprint?: string | null;
      ssh_user?: string | null;
      is_root: boolean;
      os_info?: string | null;
      discovered_apps: { directory: string; frameworks: string[]; sensitive_files: string[] }[];
      vhosts: string[];
      findings: {
        title: string;
        category: string;
        cwe_id?: string | null;
        severity: string;
        priority_score: number;
        location: string;
        sanitized_evidence: string;
        remediation: string;
      }[];
      findings_persisted: number;
      connection_disposed: boolean;
      error?: string | null;
    }>(
      `/organizations/${orgId}/servers/${serverId}/ssh-audit`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  // Scans
  listScans: (orgId: string, token: string) =>
    apiFetch<ScanRunItem[]>(`/organizations/${orgId}/scans`, {}, token),

  runCodeScan: (
    orgId: string,
    payload: { filename: string; language: string; code: string },
    token: string,
  ) =>
    apiFetch<{ scan_run: ScanRunItem; findings: FindingItem[]; meta: any }>(
      `/organizations/${orgId}/scans/code`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  runDependencyScan: (
    orgId: string,
    payload: { manifest_type: string; content: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/dependencies`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  runWebScan: (orgId: string, websiteId: string, token: string) =>
    apiFetch<{ scan_run: ScanRunItem; findings: FindingItem[]; meta: any }>(
      `/organizations/${orgId}/scans/web`,
      { method: "POST", body: JSON.stringify({ website_id: websiteId }) },
      token,
    ),

  runDatabaseAudit: (
    orgId: string,
    payload: {
      db_engine: string;
      host: string;
      port: number;
      publicly_accessible: boolean;
      tls_enforced: boolean;
      excessive_root_grants: boolean;
      encrypted_backups: boolean;
    },
    token: string,
  ) =>
    apiFetch<{ scan_run: ScanRunItem; findings: FindingItem[]; meta: any }>(
      `/organizations/${orgId}/scans/database`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  // Findings & Components
  listFindings: (orgId: string, token: string, detectionMethod?: string) => {
    const qs = detectionMethod ? `?detection_method=${encodeURIComponent(detectionMethod)}` : "";
    return apiFetch<FindingItem[]>(`/organizations/${orgId}/findings${qs}`, {}, token);
  },

  updateFindingStatus: (orgId: string, findingId: string, status: string, token: string) =>
    apiFetch<FindingItem>(
      `/organizations/${orgId}/findings/${findingId}`,
      { method: "PATCH", body: JSON.stringify({ status }) },
      token,
    ),

  listComponents: (orgId: string, token: string) =>
    apiFetch<ComponentItem[]>(`/organizations/${orgId}/components`, {}, token),

  addComponent: (
    orgId: string,
    payload: { component_type: string; name: string; installed_version: string },
    token: string,
  ) =>
    apiFetch<ComponentItem>(
      `/organizations/${orgId}/components`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  // Events, Members, Audit Logs
  listEvents: (orgId: string, token: string) =>
    apiFetch<SecurityEventItem[]>(`/organizations/${orgId}/events`, {}, token),

  createEvent: (
    orgId: string,
    payload: { event_type: string; severity: string; summary: string; redacted_payload?: string },
    token: string,
  ) =>
    apiFetch<SecurityEventItem>(
      `/organizations/${orgId}/events`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  listMembers: (orgId: string, token: string) =>
    apiFetch<MemberItem[]>(`/organizations/${orgId}/members`, {}, token),

  addMember: (
    orgId: string,
    payload: { email: string; full_name: string; password: string; role: string },
    token: string,
  ) =>
    apiFetch<MemberItem>(
      `/organizations/${orgId}/members`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  listAuditLogs: (orgId: string, token: string) =>
    apiFetch<AuditLogItem[]>(`/organizations/${orgId}/audit-logs`, {}, token),

  // Advanced Scanners & Automation
  runSslDnsScan: (orgId: string, domain: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/ssl-dns`,
      { method: "POST", body: JSON.stringify({ domain }) },
      token,
    ),

  runMalwareFimScan: (
    orgId: string,
    payload: { filename: string; content: string; expected_sha256?: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/malware-fim`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  runSshMalwareHunt: (
    orgId: string,
    payload: {
      ssh_target: string;
      auth_method: "password" | "key";
      password?: string;
      private_key?: string;
      authorized_directories: string[];
    },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/malware-ssh`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  listFimBaselines: (orgId: string, token: string) =>
    apiFetch<any[]>(`/organizations/${orgId}/fim/baselines`, {}, token),

  createFimBaseline: (
    orgId: string,
    payload: { filepath: string; sha256: string; notes?: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/fim/baselines`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  verifyFimBaseline: (
    orgId: string,
    baselineId: string,
    payload: { current_content?: string; current_sha256?: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/fim/baselines/${baselineId}/verify`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  deleteFimBaseline: (orgId: string, baselineId: string, token: string) =>
    apiFetch<void>(`/organizations/${orgId}/fim/baselines/${baselineId}`, { method: "DELETE" }, token),

  listMalwareRules: (orgId: string, token: string) =>
    apiFetch<any[]>(`/organizations/${orgId}/malware/rules`, {}, token),

  createMalwareRule: (
    orgId: string,
    payload: {
      rule_code: string;
      category: string;
      title: string;
      severity: string;
      pattern: string;
      remediation: string;
    },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/malware/rules`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  runApiAudit: (orgId: string, endpointUrl: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/api-audit`,
      { method: "POST", body: JSON.stringify({ endpoint_url: endpointUrl }) },
      token,
    ),

  listSchedules: (orgId: string, token: string) =>
    apiFetch<any[]>(`/organizations/${orgId}/schedules`, {}, token),

  createSchedule: (
    orgId: string,
    payload: { profile: string; schedule_cron: string; website_id?: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/schedules`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  toggleSchedule: (orgId: string, scheduleId: string, status: "active" | "paused", token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/schedules/${scheduleId}`,
      { method: "PATCH", body: JSON.stringify({ status }) },
      token,
    ),

  deleteSchedule: (orgId: string, scheduleId: string, token: string) =>
    apiFetch<void>(`/organizations/${orgId}/schedules/${scheduleId}`, { method: "DELETE" }, token),

  listRules: (orgId: string, token: string) =>
    apiFetch<any[]>(`/organizations/${orgId}/rules`, {}, token),

  createRule: (
    orgId: string,
    payload: {
      rule_code: string;
      engine: string;
      category: string;
      cwe_id?: string;
      asvs_control?: string;
      default_severity: string;
      remediation_guidance: string;
    },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/rules`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  // Recon, Compliance & Alerts
  runReconScan: (orgId: string, target: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/recon`,
      { method: "POST", body: JSON.stringify({ target }) },
      token,
    ),

  getComplianceScorecard: (orgId: string, token: string) =>
    apiFetch<any>(`/organizations/${orgId}/compliance/scorecard`, {}, token),

  listAlertChannels: (orgId: string, token: string) =>
    apiFetch<any[]>(`/organizations/${orgId}/notifications/channels`, {}, token),

  createAlertChannel: (
    orgId: string,
    payload: { channel_type: string; name: string; destination: string; min_severity: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/notifications/channels`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  testAlertChannel: (orgId: string, channelId: string, token: string) =>
    apiFetch<{ sent: boolean; message: string }>(
      `/organizations/${orgId}/notifications/channels/${channelId}/test`,
      { method: "POST" },
      token,
    ),

  deleteAlertChannel: (orgId: string, channelId: string, token: string) =>
    apiFetch<void>(
      `/organizations/${orgId}/notifications/channels/${channelId}`,
      { method: "DELETE" },
      token,
    ),

  // SecOps: Log Anomaly, WAF Generator, Crypto Lab & Incident Response
  runLogAnalysis: (
    orgId: string,
    payload: { source_name: string; log_content: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/log-analysis`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  generateWafRules: (
    orgId: string,
    payload: { target_stack: string; domain: string; block_ips: string[]; wordpress_mode: boolean },
    token: string,
  ) =>
    apiFetch<{ target_stack: string; domain: string; config: string }>(
      `/organizations/${orgId}/security/waf-generator`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  inspectJwt: (orgId: string, jwtToken: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/security/jwt-inspect`,
      { method: "POST", body: JSON.stringify({ token: jwtToken }) },
      token,
    ),

  auditPassword: (orgId: string, password: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/security/password-audit`,
      { method: "POST", body: JSON.stringify({ password }) },
      token,
    ),

  listIncidents: (orgId: string, token: string) =>
    apiFetch<{ incidents: any[]; playbooks: any[] }>(`/organizations/${orgId}/incidents`, {}, token),

  createIncident: (
    orgId: string,
    payload: { title: string; severity: string; playbook_id?: string; notes?: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/incidents`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  updateIncidentStatus: (orgId: string, incidentId: string, status: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/incidents/${incidentId}`,
      { method: "PATCH", body: JSON.stringify({ status }) },
      token,
    ),

  // Attack Surface, Batch Web Scan & Git Repo Scanner
  runSubdomainScan: (orgId: string, rootDomain: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/subdomains`,
      { method: "POST", body: JSON.stringify({ root_domain: rootDomain }) },
      token,
    ),

  runBatchWebScan: (orgId: string, token: string) =>
    apiFetch<any>(`/organizations/${orgId}/scans/web-batch`, { method: "POST" }, token),

  runGitRepoScan: (orgId: string, repoUrl: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/git-repo`,
      { method: "POST", body: JSON.stringify({ repo_url: repoUrl }) },
      token,
    ),

  // Docker, Email Security, Remediation Hub & CI/CD Gates
  runDockerAudit: (
    orgId: string,
    payload: { filename: string; content: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/dockerfile-audit`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  runEmailSecurityAudit: (orgId: string, domain: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/scans/email-security`,
      { method: "POST", body: JSON.stringify({ domain }) },
      token,
    ),

  getRemediationPlan: (orgId: string, token: string) =>
    apiFetch<{ total_open: number; items: any[] }>(
      `/organizations/${orgId}/remediation/plan`,
      {},
      token,
    ),

  evaluateCicdGate: (
    orgId: string,
    payload: { max_critical: number; max_high: number; provider: "github" | "gitlab" },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/security/cicd-gate`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  // ---------- CISO & Security Officer Suite ----------
  getCisoBriefing: (orgId: string, token: string) =>
    apiFetch<any>(`/organizations/${orgId}/ciso/briefing`, {}, token),

  listOfficerChecklists: (orgId: string, token: string) =>
    apiFetch<{ items: any[] }>(`/organizations/${orgId}/ciso/checklists`, {}, token),

  createOfficerChecklist: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/checklists`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  bootstrapOfficerChecklists: (orgId: string, token: string) =>
    apiFetch<{ created: number; items: any[] }>(
      `/organizations/${orgId}/ciso/checklists/bootstrap`,
      { method: "POST" },
      token,
    ),

  updateOfficerChecklist: (orgId: string, itemId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/checklists/${itemId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    ),

  deleteOfficerChecklist: (orgId: string, itemId: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/checklists/${itemId}`,
      { method: "DELETE" },
      token,
    ),

  listRisks: (orgId: string, token: string) =>
    apiFetch<{ items: any[]; matrix_5x5: number[][] }>(
      `/organizations/${orgId}/ciso/risks`,
      {},
      token,
    ),

  createRisk: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/risks`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  importFindingsToRisks: (orgId: string, token: string) =>
    apiFetch<{ imported: number }>(
      `/organizations/${orgId}/ciso/risks/import-findings`,
      { method: "POST" },
      token,
    ),

  updateRisk: (orgId: string, riskId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/risks/${riskId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    ),

  deleteRisk: (orgId: string, riskId: string, token: string) =>
    apiFetch<any>(`/organizations/${orgId}/ciso/risks/${riskId}`, { method: "DELETE" }, token),

  listRiskExceptions: (orgId: string, token: string) =>
    apiFetch<{ items: any[] }>(`/organizations/${orgId}/ciso/exceptions`, {}, token),

  createRiskException: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/exceptions`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  decideRiskException: (
    orgId: string,
    excId: string,
    payload: { status: string; approver: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/exceptions/${excId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    ),

  deleteRiskException: (orgId: string, excId: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/exceptions/${excId}`,
      { method: "DELETE" },
      token,
    ),

  listPolicies: (orgId: string, token: string) =>
    apiFetch<{ items: any[] }>(`/organizations/${orgId}/ciso/policies`, {}, token),

  createPolicy: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/policies`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  bootstrapPolicies: (orgId: string, token: string) =>
    apiFetch<{ created: number; items: any[] }>(
      `/organizations/${orgId}/ciso/policies/bootstrap`,
      { method: "POST" },
      token,
    ),

  updatePolicy: (orgId: string, policyId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/policies/${policyId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    ),

  deletePolicy: (orgId: string, policyId: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/policies/${policyId}`,
      { method: "DELETE" },
      token,
    ),

  listVendors: (orgId: string, token: string) =>
    apiFetch<{ items: any[] }>(`/organizations/${orgId}/ciso/vendors`, {}, token),

  createVendor: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/vendors`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  updateVendor: (orgId: string, vendorId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/vendors/${vendorId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    ),

  deleteVendor: (orgId: string, vendorId: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/ciso/vendors/${vendorId}`,
      { method: "DELETE" },
      token,
    ),

  getFrameworkReadiness: (orgId: string, token: string) =>
    apiFetch<{ frameworks: any[] }>(`/organizations/${orgId}/ciso/frameworks`, {}, token),

  getExecutiveBoardReport: (orgId: string, token: string) =>
    apiFetch<{ markdown: string; generated_at: string }>(
      `/organizations/${orgId}/ciso/board-report`,
      {},
      token,
    ),

  // ---------- Ethical Hacker & Pentest Assessment Suite ----------
  listPentestEngagements: (orgId: string, token: string) =>
    apiFetch<{ items: any[] }>(`/organizations/${orgId}/pentest/engagements`, {}, token),

  createPentestEngagement: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/engagements`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  updatePentestEngagement: (orgId: string, engId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/engagements/${engId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    ),

  deletePentestEngagement: (orgId: string, engId: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/engagements/${engId}`,
      { method: "DELETE" },
      token,
    ),

  listWstgCases: (orgId: string, engId: string, token: string) =>
    apiFetch<{ summary: any; items: any[] }>(
      `/organizations/${orgId}/pentest/engagements/${engId}/wstg`,
      {},
      token,
    ),

  updateWstgCase: (orgId: string, caseId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/wstg/${caseId}`,
      { method: "PATCH", body: JSON.stringify(payload) },
      token,
    ),

  getPentestReport: (orgId: string, engId: string, token: string) =>
    apiFetch<{ markdown: string; coverage_pct: number }>(
      `/organizations/${orgId}/pentest/engagements/${engId}/report`,
      {},
      token,
    ),

  auditCspPolicy: (
    orgId: string,
    payload: { csp_header?: string; target_url?: string },
    token: string,
  ) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/csp-audit`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  inspectPassiveSurface: (orgId: string, target_url: string, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/passive-surface`,
      { method: "POST", body: JSON.stringify({ target_url }) },
      token,
    ),

  calculateCvss: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/cvss/calculate`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),

  logPentestFinding: (orgId: string, payload: any, token: string) =>
    apiFetch<any>(
      `/organizations/${orgId}/pentest/cvss/log-finding`,
      { method: "POST", body: JSON.stringify(payload) },
      token,
    ),
};
