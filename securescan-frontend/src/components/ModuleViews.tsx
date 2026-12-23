import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Download,
  Play,
  Plus,
  Shield,
  ShieldAlert,
  Terminal,
  Trash2,
  Upload,
} from "lucide-react";
import { api, type FindingItem } from "../lib/api";
import { useAuthStore } from "../store/authStore";
import {
  DependencyScaSubModule,
  SecretsEntropySubModule,
  ServerLogHealthSubModule,
  WebsiteExposureSubModule,
} from "./CoreSubModules";

function SeverityBadge({ severity }: { severity: string }) {
  const styles: Record<string, string> = {
    critical: "bg-red-100 text-red-800 border-red-200",
    high: "bg-amber-100 text-amber-800 border-amber-200",
    medium: "bg-blue-100 text-blue-800 border-blue-200",
    low: "bg-teal-100 text-teal-800 border-teal-200",
  };
  return (
    <span
      className={`inline-flex px-2 py-0.5 rounded-full text-xs font-semibold border capitalize ${
        styles[severity] ?? "bg-slate-100 text-slate-700 border-slate-200"
      }`}
    >
      {severity}
    </span>
  );
}

/* ==================== 1. WEBSITES VIEW ==================== */
export function WebsitesView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [subTab, setSubTab] = useState<"portfolio" | "exposure">("portfolio");
  const [domain, setDomain] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [framework, setFramework] = useState("Laravel / PHP");
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<{
    scan_run: any;
    findings: FindingItem[];
    meta: any;
  } | null>(null);
  const [batchResult, setBatchResult] = useState<any | null>(null);

  const batchScanMut = useMutation({
    mutationFn: () => api.runBatchWebScan(activeOrgId!, token!),
    onSuccess: (res) => {
      setBatchResult(res);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["scans", activeOrgId] });
    },
  });

  const { data: websites = [], isLoading } = useQuery({
    queryKey: ["websites", activeOrgId],
    queryFn: () => api.listWebsites(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const deleteSiteMut = useMutation({
    mutationFn: (id: string) => api.deleteWebsite(activeOrgId!, id, token!),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["websites", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const createMut = useMutation({
    mutationFn: () =>
      api.createWebsite(
        activeOrgId!,
        { domain, base_url: baseUrl, detected_framework: framework },
        token!,
      ),
    onSuccess: () => {
      setDomain("");
      setBaseUrl("");
      qc.invalidateQueries({ queryKey: ["websites", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const verifyMut = useMutation({
    mutationFn: (id: string) => api.verifyWebsite(activeOrgId!, id, token!),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["websites", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const scanMut = useMutation({
    mutationFn: (id: string) => api.runWebScan(activeOrgId!, id, token!),
    onMutate: () => {
      setScanError(null);
    },
    onSuccess: (res) => {
      setScanResult(res);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["scans", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["audit-logs", activeOrgId] });
    },
    onError: (err: any) => setScanError(`Scan blocked/failed: ${err.message}`),
  });

  return (
    <div className="space-y-6">
      <div className="flex gap-2 border-b border-slate-200 pb-2">
        <button
          type="button"
          onClick={() => setSubTab("portfolio")}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
            subTab === "portfolio" ? "bg-[#0f2136] text-white" : "bg-white border border-slate-200 text-slate-600"
          }`}
        >
          Portfolio &amp; Passive Web Scan
        </button>
        <button
          type="button"
          onClick={() => setSubTab("exposure")}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
            subTab === "exposure" ? "bg-[#0f2136] text-white" : "bg-white border border-slate-200 text-slate-600"
          }`}
        >
          Sensitive File Exposure Audit (/.env, /.git, /backup.sql)
        </button>
        <button
          type="button"
          disabled={batchScanMut.isPending}
          onClick={() => batchScanMut.mutate()}
          className="ml-auto px-3.5 py-1.5 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-xs font-semibold inline-flex items-center gap-1.5 disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          {batchScanMut.isPending ? "Scanning All Verified Sites..." : "Scan All Verified Websites"}
        </button>
      </div>

      {batchResult && (
        <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
          <div className="px-5 py-3 border-b border-slate-200 text-xs font-semibold text-[#0f2136]">
            Portfolio Batch Scan Complete — {batchResult.scanned_count} Website(s) • {batchResult.total_findings} Finding(s)
          </div>
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase">
              <tr>
                <th className="px-5 py-2">Domain</th>
                <th className="px-5 py-2">HTTP</th>
                <th className="px-5 py-2">Latency</th>
                <th className="px-5 py-2">Findings</th>
                <th className="px-5 py-2">Grade</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {batchResult.results.map((r: any) => (
                <tr key={r.website_id}>
                  <td className="px-5 py-2 font-semibold text-[#0f2136]">{r.domain}</td>
                  <td className="px-5 py-2 font-mono">{r.status_code ?? "Unreachable"}</td>
                  <td className="px-5 py-2 font-mono">{r.elapsed_ms} ms</td>
                  <td className="px-5 py-2">{r.findings_count}</td>
                  <td className="px-5 py-2 font-bold text-[#1d9a82]">{r.grade}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {subTab === "exposure" ? (
        <WebsiteExposureSubModule websites={websites} />
      ) : (
        <>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          createMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
      >
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Domain</label>
          <input
            required
            placeholder="app.example.com"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Base URL</label>
          <input
            required
            placeholder="https://example.com"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Framework</label>
          <select
            value={framework}
            onChange={(e) => setFramework(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
          >
            <option>Laravel / PHP</option>
            <option>WordPress / WooCommerce</option>
            <option>Custom PHP</option>
            <option>Node.js / Next.js</option>
            <option>Python / Django</option>
          </select>
        </div>
        <button
          type="submit"
          disabled={createMut.isPending}
          className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-sm font-semibold flex items-center justify-center gap-1.5 hover:bg-[#1a3552]"
        >
          <Plus className="w-4 h-4" />
          Add Website
        </button>
      </form>

      {scanError && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
          {scanError}
        </div>
      )}

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
            <tr>
              <th className="px-5 py-3">Domain / URL</th>
              <th className="px-5 py-3">Framework</th>
              <th className="px-5 py-3">Ownership</th>
              <th className="px-5 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {isLoading ? (
              <tr>
                <td colSpan={4} className="px-5 py-6 text-center text-slate-400">
                  Loading websites...
                </td>
              </tr>
            ) : websites.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-5 py-6 text-center text-xs text-slate-400">
                  No websites added yet. Add a domain above, verify ownership, and run a passive web scan.
                </td>
              </tr>
            ) : (
              websites.map((w) => (
                <tr key={w.id} className="hover:bg-slate-50/70">
                  <td className="px-5 py-3.5">
                    <div className="font-semibold text-[#0f2136]">{w.domain}</div>
                    <div className="text-xs text-slate-500">{w.base_url}</div>
                  </td>
                  <td className="px-5 py-3.5 text-slate-600">{w.detected_framework || "Unknown"}</td>
                  <td className="px-5 py-3.5">
                    {w.verification_status === "verified" ? (
                      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                        <CheckCircle2 className="w-3.5 h-3.5" /> Verified
                      </span>
                    ) : (
                      <span className="inline-flex px-2.5 py-0.5 rounded-full text-xs font-medium bg-amber-50 text-amber-700 border border-amber-200">
                        Pending verification
                      </span>
                    )}
                  </td>
                  <td className="px-5 py-3.5 text-right space-x-2">
                    {w.verification_status !== "verified" ? (
                      <button
                        onClick={() => verifyMut.mutate(w.id)}
                        className="px-3 py-1.5 rounded-lg bg-emerald-600 text-white text-xs font-semibold hover:bg-emerald-700"
                      >
                        Verify Domain
                      </button>
                    ) : (
                      <button
                        onClick={() => scanMut.mutate(w.id)}
                        disabled={scanMut.isPending}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-[#1d9a82] text-white text-xs font-semibold hover:bg-[#17826d] disabled:opacity-50"
                      >
                        <Play className="w-3.5 h-3.5" />
                        {scanMut.isPending ? "Scanning..." : "Run Passive Web Scan"}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => deleteSiteMut.mutate(w.id)}
                      title="Remove website"
                      className="inline-flex items-center px-2 py-1.5 rounded-lg border border-red-200 text-red-700 text-xs hover:bg-red-50"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Live Passive Web Scan Logs, Telemetry & Detailed Results */}
      {scanResult && (
        <div className="space-y-4">
          {/* Telemetry Summary Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="bg-white rounded-xl border border-slate-200 p-4">
              <div className="text-xs text-slate-500">HTTP Status</div>
              <div className="mt-1 text-xl font-bold text-[#0f2136]">
                {scanResult.meta?.status_code ?? "Unreachable"}
              </div>
              <div className="text-[11px] text-slate-500 truncate">{scanResult.meta?.final_url}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 p-4">
              <div className="text-xs text-slate-500">Response Time</div>
              <div className="mt-1 text-xl font-bold text-[#1d9a82]">
                {scanResult.meta?.elapsed_ms ?? 0} ms
              </div>
              <div className="text-[11px] text-slate-500 font-mono">
                {scanResult.scan_run?.correlation_id}
              </div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 p-4">
              <div className="text-xs text-slate-500">Headers Inspected</div>
              <div className="mt-1 text-xl font-bold text-[#0f2136]">
                {scanResult.meta?.headers_checked?.length ?? 0}
              </div>
              <div className="text-[11px] text-slate-500">Passive read-only</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 p-4">
              <div className="text-xs text-slate-500">Findings Recorded</div>
              <div className="mt-1 text-xl font-bold text-amber-700">
                {scanResult.findings.length}
              </div>
              <div className="text-[11px] text-slate-500">Saved to Threats &amp; Reports</div>
            </div>
          </div>

          {/* Live Execution Logs Terminal */}
          <div className="bg-slate-950 text-emerald-200 rounded-xl border border-slate-800 p-5 space-y-2">
            <div className="flex items-center justify-between text-xs text-teal-300 font-semibold uppercase tracking-wider">
              <span className="flex items-center gap-2">
                <Terminal className="w-4 h-4" /> Live Passive Scan Logs
              </span>
              <span className="font-mono text-slate-400">{scanResult.scan_run?.status}</span>
            </div>
            <pre className="text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap max-h-64 overflow-y-auto">
              {(scanResult.meta?.logs || []).join("\n")}
            </pre>
          </div>

          {/* Detailed Security Findings */}
          <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#0f2136]">
              Scan Results &amp; Findings ({scanResult.findings.length})
            </h3>
            {scanResult.findings.length === 0 ? (
              <div className="text-xs text-emerald-700 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4" /> All checked security headers and passive controls passed!
              </div>
            ) : (
              <div className="space-y-3">
                {scanResult.findings.map((f) => (
                  <div key={f.id} className="p-4 rounded-lg border border-slate-200 bg-slate-50/70 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <div className="font-semibold text-sm text-[#0f2136]">
                        {f.title} {f.cwe_id ? <span className="text-xs text-slate-500">({f.cwe_id})</span> : null}
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono text-slate-600">P={f.priority_score}/10</span>
                        <SeverityBadge severity={f.severity} />
                      </div>
                    </div>
                    <div className="text-xs text-slate-600">{f.sanitized_evidence}</div>
                    <div className="text-xs text-emerald-800">
                      <strong>Remediation:</strong> {f.remediation}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Observed HTTP Response Headers */}
          {scanResult.meta?.response_headers &&
            Object.keys(scanResult.meta.response_headers).length > 0 && (
              <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
                <h3 className="text-sm font-semibold text-[#0f2136]">
                  Observed HTTP Response Headers ({Object.keys(scanResult.meta.response_headers).length})
                </h3>
                <div className="divide-y divide-slate-100 text-xs font-mono max-h-56 overflow-y-auto">
                  {Object.entries(scanResult.meta.response_headers).map(([k, v]) => (
                    <div key={k} className="py-1.5 flex gap-3">
                      <span className="font-semibold text-[#0f2136] w-52 shrink-0">{k}</span>
                      <span className="text-slate-600 break-all">{String(v)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
        </div>
      )}
        </>
      )}
    </div>
  );
}

/* ==================== 2. SERVERS VIEW (DIRECT SSH USER@HOST + DOMAINS + CODEBASE AUDIT) ==================== */
export function ServersView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [serverSubTab, setServerSubTab] = useState<"audit" | "logs_health">("audit");

  const formRef = useRef<HTMLFormElement | null>(null);
  const passwordRef = useRef<HTMLInputElement | null>(null);

  // Direct SSH command/target state (e.g. "ssh root@187.127.139.27")
  const [sshTarget, setSshTarget] = useState("");
  const [authMethod, setAuthMethod] = useState<"password" | "key">("password");
  const [sshPassword, setSshPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [authorizedDirs, setAuthorizedDirs] = useState("/var/www/html, /var/www");
  const [expectedFp, setExpectedFp] = useState("");
  const [sshRes, setSshRes] = useState<any | null>(null);
  const [loadedHint, setLoadedHint] = useState<string | null>(null);
  const [addedDomainMsg, setAddedDomainMsg] = useState<string | null>(null);
  const [trackingDomain, setTrackingDomain] = useState<string | null>(null);
  const [quickSslRes, setQuickSslRes] = useState<any | null>(null);

  const { data: servers = [] } = useQuery({
    queryKey: ["servers", activeOrgId],
    queryFn: () => api.listServers(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const { data: trackedWebsites = [] } = useQuery({
    queryKey: ["websites", activeOrgId],
    queryFn: () => api.listWebsites(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const trackedSet = new Set(trackedWebsites.map((w) => w.domain.toLowerCase()));

  const addDomainMut = useMutation({
    mutationFn: async ({ domain, framework }: { domain: string; framework: string }) => {
      setTrackingDomain(domain);
      return api.bulkCreateWebsites(
        activeOrgId!,
        {
          domains: [{ domain, base_url: `https://${domain}`, detected_framework: framework }],
          auto_verify: true,
        },
        token!,
      );
    },
    onSuccess: (res, vars) => {
      setTrackingDomain(null);
      setAddedDomainMsg(
        res.created > 0
          ? `Tracked & verified ${vars.domain} in Websites! You can now run Passive Web Scans on it.`
          : `${vars.domain} is already tracked in Websites.`,
      );
      qc.invalidateQueries({ queryKey: ["websites", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
    onError: (err: any) => {
      setTrackingDomain(null);
      setAddedDomainMsg(`Failed to track domain: ${err.message}`);
    },
  });

  const trackAllMut = useMutation({
    mutationFn: (domains: string[]) =>
      api.bulkCreateWebsites(
        activeOrgId!,
        {
          domains: domains.map((d) => ({
            domain: d,
            base_url: `https://${d}`,
            detected_framework: "Discovered via SSH",
          })),
          auto_verify: true,
        },
        token!,
      ),
    onSuccess: (res) => {
      setAddedDomainMsg(
        `Tracked & verified ${res.created} new domain(s) (${res.already_tracked} already tracked). Open Websites tab to run scans.`,
      );
      qc.invalidateQueries({ queryKey: ["websites", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const quickSslMut = useMutation({
    mutationFn: (domain: string) => api.runSslDnsScan(activeOrgId!, domain, token!),
    onSuccess: (res) => {
      setQuickSslRes(res);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const quickSshMut = useMutation({
    mutationFn: () =>
      api.runQuickSshAudit(
        activeOrgId!,
        {
          ssh_target: sshTarget,
          auth_method: authMethod,
          password: authMethod === "password" ? sshPassword : undefined,
          private_key: authMethod === "key" ? privateKey : undefined,
          authorized_directories: authorizedDirs
            .split(",")
            .map((d) => d.trim())
            .filter(Boolean),
          expected_host_fingerprint: expectedFp.trim() || undefined,
        },
        token!,
      ),
    onMutate: () => {
      setLoadedHint(null);
      setAddedDomainMsg(null);
    },
    onSuccess: (res) => {
      setSshRes(res);
      setSshPassword("");
      setPrivateKey("");
      qc.invalidateQueries({ queryKey: ["servers", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["components", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["scans", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["audit-logs", activeOrgId] });
    },
  });

  function handleLoadInForm(hostname: string, port: number) {
    const cmd = port === 22 ? `ssh root@${hostname}` : `ssh -p ${port} root@${hostname}`;
    setSshTarget(cmd);
    setAuthMethod("password");
    setLoadedHint(`Loaded ${cmd} into the SSH form. Enter your SSH password below and click Connect to audit domains & codebase.`);
    formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    setTimeout(() => passwordRef.current?.focus(), 250);
  }

  return (
    <div className="space-y-6">
      <div className="flex gap-2 border-b border-slate-200 pb-2">
        <button
          type="button"
          onClick={() => setServerSubTab("audit")}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
            serverSubTab === "audit" ? "bg-[#0f2136] text-white" : "bg-white border border-slate-200 text-slate-600"
          }`}
        >
          SSH Domains, Codebase &amp; Cybersecurity Audit
        </button>
        <button
          type="button"
          onClick={() => setServerSubTab("logs_health")}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
            serverSubTab === "logs_health" ? "bg-[#0f2136] text-white" : "bg-white border border-slate-200 text-slate-600"
          }`}
        >
          SSH Brute-Force Logs, Cron Jobs &amp; System Health
        </button>
      </div>

      {serverSubTab === "logs_health" ? (
        <ServerLogHealthSubModule />
      ) : (
        <>
      {/* Direct SSH Connect & Live Security Audit (supports "ssh user@host" + password or key) */}
      <form
        ref={formRef}
        onSubmit={(e) => {
          e.preventDefault();
          quickSshMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-6 space-y-4"
      >
        <div>
          <h3 className="text-base font-semibold text-[#0f2136] flex items-center gap-2">
            <Terminal className="w-4 h-4 text-[#1d9a82]" /> Direct SSH Access — Domains, Codebase &amp; Security Audit
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Connect over encrypted SSH (e.g. <code className="font-mono text-[#0f2136]">ssh root@187.127.139.27</code>) to discover hosted domains, detect each codebase (Laravel, WordPress, Node, Python), check codebase security features (SAST, secrets, malware, .git, .env permissions), and audit server hardening.
          </p>
        </div>

        {loadedHint && (
          <div className="p-3 rounded-lg bg-blue-50 border border-blue-200 text-xs text-blue-800">
            {loadedHint}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="md:col-span-2">
            <label className="block text-xs font-medium text-slate-600 mb-1">
              SSH Command / Target
            </label>
            <input
              required
              value={sshTarget}
              onChange={(e) => setSshTarget(e.target.value)}
              placeholder="ssh root@187.127.139.27"
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1d9a82]"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Authentication</label>
            <select
              value={authMethod}
              onChange={(e) => setAuthMethod(e.target.value as "password" | "key")}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="password">SSH Password</option>
              <option value="key">SSH Private Key (Recommended)</option>
            </select>
          </div>
        </div>

        {authMethod === "password" ? (
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              SSH Password (ephemeral — disposed immediately after audit)
            </label>
            <input
              ref={passwordRef}
              type="password"
              required
              value={sshPassword}
              onChange={(e) => setSshPassword(e.target.value)}
              placeholder="Enter SSH password"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-[#1d9a82]"
            />
          </div>
        ) : (
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              SSH Private Key (PEM / OpenSSH — ephemeral)
            </label>
            <textarea
              rows={4}
              required
              value={privateKey}
              onChange={(e) => setPrivateKey(e.target.value)}
              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
              className="w-full font-mono text-xs p-3 border border-slate-300 rounded-lg bg-slate-50"
            />
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Authorized Directories (auto-discovers Nginx/Apache &amp; /home roots too)
            </label>
            <input
              value={authorizedDirs}
              onChange={(e) => setAuthorizedDirs(e.target.value)}
              placeholder="/var/www/html, /var/www"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Expected Host Key Fingerprint (optional pinning)
            </label>
            <input
              value={expectedFp}
              onChange={(e) => setExpectedFp(e.target.value)}
              placeholder="SHA256:..."
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={quickSshMut.isPending}
          className="px-5 py-2.5 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2 disabled:opacity-50"
        >
          <Play className="w-4 h-4" />
          {quickSshMut.isPending
            ? "Connecting via SSH, Discovering Domains & Auditing Codebases..."
            : "Connect via SSH & Run Live Security Audit"}
        </button>

        {quickSshMut.isError && (
          <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
            {(quickSshMut.error as Error)?.message || "SSH audit request failed"}
          </div>
        )}
      </form>

      {addedDomainMsg && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">
          {addedDomainMsg}
        </div>
      )}

      {/* Rich SSH Live Audit Results: Logs + Domains + Codebases + Security Features + Findings */}
      {sshRes && (
        <div className="space-y-4">
          {!sshRes.connected ? (
            <div className="p-4 rounded-xl bg-red-50 border border-red-200 text-xs text-red-800">
              <strong>SSH Audit Error:</strong> {sshRes.error}
            </div>
          ) : (
            <>
              {/* Host Summary Strip */}
              <div className="bg-white rounded-xl border border-slate-200 p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex flex-wrap items-center gap-4">
                  <span>
                    <strong>User:</strong> {sshRes.ssh_user}{" "}
                    {sshRes.is_root ? (
                      <span className="text-amber-700 font-semibold">(ROOT)</span>
                    ) : (
                      <span className="text-emerald-700">(least-privilege)</span>
                    )}
                  </span>
                  <span><strong>OS:</strong> {sshRes.os_info}</span>
                  <span><strong>Web Server:</strong> {sshRes.web_server_detected || "Unknown"}</span>
                  <span className="font-mono"><strong>Host Key:</strong> {sshRes.host_key_fingerprint}</span>
                </div>
                <span className="text-emerald-700 font-semibold">
                  SSH closed &amp; credentials disposed
                </span>
              </div>

              {/* Cybersecurity Audit Category Summary + Open Listening Ports */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
                  <h3 className="text-sm font-semibold text-[#0f2136]">
                    Cybersecurity Audit Breakdown
                  </h3>
                  {sshRes.category_summary && Object.keys(sshRes.category_summary).length > 0 ? (
                    <div className="flex flex-wrap gap-2">
                      {Object.entries(sshRes.category_summary).map(([cat, count]) => (
                        <span
                          key={cat}
                          className="px-3 py-1 rounded-lg bg-amber-50 border border-amber-200 text-xs font-semibold text-amber-900"
                        >
                          {cat}: {String(count)}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-emerald-700">0 issues across all audit categories.</p>
                  )}
                </div>

                <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
                  <h3 className="text-sm font-semibold text-[#0f2136]">
                    Listening TCP Ports ({sshRes.open_ports?.length ?? 0})
                  </h3>
                  {sshRes.open_ports?.length > 0 ? (
                    <div className="font-mono text-[11px] text-slate-600 max-h-28 overflow-y-auto space-y-0.5">
                      {sshRes.open_ports.map((p: string, idx: number) => (
                        <div key={idx}>{p}</div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-500">No socket data returned.</p>
                  )}
                </div>
              </div>

              {/* Live SSH Logs Terminal */}
              {sshRes.logs?.length > 0 && (
                <div className="bg-slate-950 text-emerald-200 rounded-xl border border-slate-800 p-5 space-y-2">
                  <div className="text-xs text-teal-300 font-semibold uppercase tracking-wider flex items-center gap-2">
                    <Terminal className="w-4 h-4" /> Live SSH Discovery &amp; Audit Logs
                  </div>
                  <pre className="text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap max-h-56 overflow-y-auto">
                    {sshRes.logs.join("\n")}
                  </pre>
                </div>
              )}

              {/* Discovered Domains on This Server */}
              <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-[#0f2136]">
                    Hosted Domains Discovered ({sshRes.discovered_domains?.length ?? 0})
                  </h3>
                  {sshRes.discovered_domains?.length > 0 && (
                    <button
                      type="button"
                      disabled={trackAllMut.isPending}
                      onClick={() => trackAllMut.mutate(sshRes.discovered_domains)}
                      className="px-3 py-1.5 rounded-lg bg-[#0f2136] hover:bg-[#1a3552] text-white text-xs font-semibold disabled:opacity-50"
                    >
                      {trackAllMut.isPending
                        ? "Tracking All..."
                        : `Track & Verify All (${sshRes.discovered_domains.length})`}
                    </button>
                  )}
                </div>

                {addedDomainMsg && (
                  <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">
                    {addedDomainMsg}
                  </div>
                )}

                {sshRes.discovered_domains?.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {sshRes.discovered_domains.map((dom: string) => {
                      const isTracked = trackedSet.has(dom.toLowerCase());
                      const isBusy = trackingDomain === dom;
                      return (
                        <div
                          key={dom}
                          className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-50 border border-slate-200 text-xs"
                        >
                          <span className="font-semibold text-[#0f2136]">{dom}</span>
                          {isTracked ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 text-[11px] font-semibold">
                              <CheckCircle2 className="w-3 h-3" /> Tracked
                            </span>
                          ) : (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => addDomainMut.mutate({ domain: dom, framework: "Detected via SSH" })}
                              className="px-2 py-0.5 rounded bg-[#1d9a82] text-white text-[11px] font-semibold hover:bg-[#17826d] disabled:opacity-50"
                            >
                              {isBusy ? "Adding..." : "+ Track"}
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={quickSslMut.isPending}
                            onClick={() => quickSslMut.mutate(dom)}
                            className="px-2 py-0.5 rounded bg-slate-200 hover:bg-slate-300 text-slate-800 text-[11px] font-medium"
                          >
                            SSL/DNS
                          </button>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <p className="text-xs text-slate-500">
                    No Nginx/Apache server_name domains found in standard vhost folders. Check discovered codebase directories below.
                  </p>
                )}

                {quickSslRes && (
                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs space-y-1">
                    <div className="font-semibold text-[#0f2136]">
                      Quick SSL &amp; DNS Check: {quickSslRes.domain}
                    </div>
                    <div>
                      TLS: <strong>{quickSslRes.tls_supported ? `${quickSslRes.tls_version} (${quickSslRes.days_until_expiry}d left)` : "Unavailable"}</strong> •{" "}
                      SPF: <strong>{quickSslRes.spf_record ? "OK" : "Missing"}</strong> •{" "}
                      DMARC: <strong>{quickSslRes.dmarc_record ? "OK" : "Missing"}</strong> •{" "}
                      Findings: <strong>{quickSslRes.findings?.length ?? 0}</strong>
                    </div>
                  </div>
                )}
              </div>

              {/* Discovered Codebases & Codebase Security Features Checklist */}
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-[#0f2136]">
                  Discovered Codebases &amp; Security Feature Checks ({sshRes.discovered_apps?.length ?? 0})
                </h3>
                {sshRes.discovered_apps?.length > 0 ? (
                  sshRes.discovered_apps.map((app: any) => (
                    <div key={app.directory} className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="font-mono text-sm font-bold text-[#0f2136]">{app.directory}</div>
                          <div className="text-xs text-slate-500 mt-0.5">
                            {app.file_summary} • Sampled {app.source_files_scanned} file(s) for SAST &amp; Malware
                          </div>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {app.frameworks.map((fw: string) => (
                            <span
                              key={fw}
                              className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-800 border border-emerald-200"
                            >
                              {fw}
                            </span>
                          ))}
                        </div>
                      </div>

                      {app.domains?.length > 0 && (
                        <div className="text-xs text-slate-600">
                          <strong>Mapped Domains:</strong> {app.domains.join(", ")}
                        </div>
                      )}

                      {app.security_checks?.length > 0 && (
                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5 pt-1">
                          {app.security_checks.map((chk: any) => (
                            <div
                              key={chk.name}
                              className={`p-3 rounded-lg border text-xs ${
                                chk.passed
                                  ? "bg-emerald-50/50 border-emerald-200"
                                  : "bg-red-50/60 border-red-200"
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2 font-semibold">
                                <span className="text-[#0f2136]">{chk.name}</span>
                                <span className={chk.passed ? "text-emerald-700" : "text-red-700"}>
                                  {chk.passed ? "PASS" : "ISSUE"}
                                </span>
                              </div>
                              <div className="text-slate-600 mt-1">{chk.detail}</div>
                            </div>
                          ))}
                        </div>
                      )}
                      {app.wp_plugins?.length > 0 && (
                        <div className="pt-2 space-y-1.5">
                          <div className="text-xs font-semibold text-[#0f2136]">
                            WordPress Core {app.wp_version ? `v${app.wp_version}` : ""} • Installed Plugins ({app.wp_plugins.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {app.wp_plugins.map((p: any) => (
                              <span
                                key={p.name}
                                className="px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-[11px] font-mono text-slate-700"
                              >
                                {p.name} ({p.version})
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {app.plugin_error_lines?.length > 0 && (
                        <div className="pt-2 space-y-1">
                          <div className="text-xs font-semibold text-red-800">
                            WordPress Plugin / PHP Error Log Entries ({app.plugin_error_lines.length})
                          </div>
                          <pre className="bg-red-950/95 text-red-100 text-[11px] font-mono p-3 rounded-lg overflow-x-auto max-h-40 overflow-y-auto whitespace-pre-wrap">
                            {app.plugin_error_lines.join("\n")}
                          </pre>
                        </div>
                      )}
                    </div>
                  ))
                ) : (
                  <div className="bg-white rounded-xl border border-slate-200 p-5 text-xs text-slate-500">
                    No application directories found in the specified paths. Add your custom web root path (e.g. <code className="font-mono">/home/user/public_html</code> or <code className="font-mono">/srv/app</code>) in Authorized Directories above.
                  </div>
                )}
              </div>

              {/* Detailed Findings */}
              <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
                <h3 className="text-sm font-semibold text-[#0f2136]">
                  Live SSH &amp; Codebase Findings ({sshRes.findings?.length ?? 0}, saved to Threats)
                </h3>
                {sshRes.findings?.length > 0 ? (
                  <div className="space-y-2">
                    {sshRes.findings.map((f: any, idx: number) => (
                      <div key={idx} className="p-3.5 bg-slate-50/70 rounded-lg border border-slate-200 space-y-1 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-sm text-[#0f2136]">
                            {f.title} {f.cwe_id ? <span className="text-xs text-slate-500">({f.cwe_id})</span> : null}
                          </span>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-slate-600">P={f.priority_score}/10</span>
                            <SeverityBadge severity={f.severity} />
                          </div>
                        </div>
                        <div className="font-mono text-slate-500">{f.location}</div>
                        <div className="text-slate-700">{f.sanitized_evidence}</div>
                        <div className="text-emerald-800">
                          <strong>Remediation:</strong> {f.remediation}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-xs text-emerald-800 font-medium">
                    No security issues flagged on this SSH audit.
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}

      {/* Connected Servers Inventory */}
      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-[#0f2136]">Audited Servers ({servers.length})</h3>
        </div>
        {servers.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No servers audited yet. Enter an SSH target above to connect and run your first live server audit.
          </div>
        ) : (
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
              <tr>
                <th className="px-5 py-3">Server</th>
                <th className="px-5 py-3">OS &amp; Web Stack</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {servers.map((s) => (
                <tr key={s.id}>
                  <td className="px-5 py-3.5">
                    <div className="font-semibold text-[#0f2136]">{s.name}</div>
                    <div className="text-xs text-slate-500">
                      {s.hostname}:{s.ssh_port}
                    </div>
                  </td>
                  <td className="px-5 py-3.5 text-slate-600">
                    {s.os_family} • {s.web_server}
                  </td>
                  <td className="px-5 py-3.5">
                    <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-blue-50 text-blue-700 border border-blue-200 capitalize">
                      {s.status}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 text-right space-x-2">
                    <button
                      type="button"
                      onClick={() => handleLoadInForm(s.hostname, s.ssh_port)}
                      className="px-3 py-1.5 rounded-lg bg-[#0f2136] text-white text-xs font-semibold hover:bg-[#1a3552]"
                    >
                      Load &amp; Re-Audit
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        api.deleteServer(activeOrgId!, s.id, token!).then(() => {
                          qc.invalidateQueries({ queryKey: ["servers", activeOrgId] });
                          qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
                        })
                      }
                      title="Remove server"
                      className="inline-flex items-center px-2 py-1.5 rounded-lg border border-red-200 text-red-700 text-xs hover:bg-red-50"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
        </>
      )}
    </div>
  );
}

/* ==================== 3. SOURCE CODE (SAST + SECRETS) VIEW ==================== */
const SAMPLE_VULN_PHP = `<?php
// Sample Laravel / PHP repository file for SAST + Secrets testing
$email = $_GET['email'];
$rows = DB::raw("SELECT * FROM customers WHERE email = '$email'");
echo $_GET['banner'];

// Accidental secret & debug config
APP_DEBUG=true
$aws_key = "AKIAZ9X8W7V6U5T4S3R2";
`;

export function SourceCodeView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [codeSubTab, setCodeSubTab] = useState<"sast" | "dependencies" | "secrets">("sast");
  const [filename, setFilename] = useState("CustomerRepository.php");
  const [language, setLanguage] = useState("php");
  const [code, setCode] = useState(SAMPLE_VULN_PHP);
  const [lastFindings, setLastFindings] = useState<FindingItem[] | null>(null);

  const scanMut = useMutation({
    mutationFn: () => api.runCodeScan(activeOrgId!, { filename, language, code }, token!),
    onSuccess: (res) => {
      setLastFindings(res.findings);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["scans", activeOrgId] });
    },
  });

  function handleCodeFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    if (file.name.endsWith(".py")) setLanguage("python");
    else if (file.name.endsWith(".js") || file.name.endsWith(".ts")) setLanguage("javascript");
    else if (file.name.includes(".env")) setLanguage("env");
    else setLanguage("php");
    file.text().then(setCode);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
        <button
          type="button"
          onClick={() => setCodeSubTab("sast")}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
            codeSubTab === "sast" ? "bg-[#0f2136] text-white" : "bg-white border border-slate-200 text-slate-600"
          }`}
        >
          SAST &amp; SQLi Analyzer (Upload / Paste)
        </button>
        <button
          type="button"
          onClick={() => setCodeSubTab("dependencies")}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
            codeSubTab === "dependencies" ? "bg-[#0f2136] text-white" : "bg-white border border-slate-200 text-slate-600"
          }`}
        >
          Dependency SCA / SBOM (composer.json / package.json / requirements.txt)
        </button>
        <button
          type="button"
          onClick={() => setCodeSubTab("secrets")}
          className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
            codeSubTab === "secrets" ? "bg-[#0f2136] text-white" : "bg-white border border-slate-200 text-slate-600"
          }`}
        >
          .env &amp; Secrets Entropy Auditor
        </button>
      </div>

      {codeSubTab === "dependencies" ? (
        <DependencyScaSubModule />
      ) : codeSubTab === "secrets" ? (
        <SecretsEntropySubModule />
      ) : (
        <>
      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Filename</label>
            <input
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Language</label>
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="php">PHP / Laravel / WordPress</option>
              <option value="python">Python / Django / FastAPI</option>
              <option value="javascript">JavaScript / Node.js / React</option>
              <option value="env">.env / Config</option>
            </select>
          </div>
          <label className="cursor-pointer px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center justify-center gap-1.5 h-[38px]">
            <Upload className="w-3.5 h-3.5" /> Upload Source File
            <input type="file" onChange={handleCodeFileUpload} className="hidden" />
          </label>
          <button
            onClick={() => scanMut.mutate()}
            disabled={scanMut.isPending}
            className="w-full py-2 px-4 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold flex items-center justify-center gap-2"
          >
            <Play className="w-4 h-4" />
            {scanMut.isPending ? "Scanning..." : "Run SAST + Secrets Scan"}
          </button>
        </div>

        <textarea
          rows={10}
          value={code}
          onChange={(e) => setCode(e.target.value)}
          className="w-full font-mono text-xs bg-slate-950 text-emerald-200 p-4 rounded-lg border border-slate-700"
        />
      </div>

      {lastFindings && (
        <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-[#0f2136]">
            Scan Results ({lastFindings.length} finding{lastFindings.length === 1 ? "" : "s"} persisted)
          </h3>
          {lastFindings.length === 0 ? (
            <p className="text-xs text-emerald-700">No issues detected in this snippet.</p>
          ) : (
            <div className="space-y-3">
              {lastFindings.map((f) => (
                <div key={f.id} className="p-4 rounded-lg border border-slate-200 bg-slate-50/70 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-sm text-[#0f2136]">
                      {f.title} {f.cwe_id ? <span className="text-xs text-slate-500">({f.cwe_id})</span> : null}
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono text-slate-600">P={f.priority_score}/10</span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                  </div>
                  <div className="text-xs text-slate-500 font-mono">{f.location}</div>
                  <div className="text-xs text-slate-700 bg-white px-2.5 py-1.5 rounded border border-slate-200 font-mono">
                    {f.sanitized_evidence}
                  </div>
                  <div className="text-xs text-emerald-800">
                    <strong>Remediation:</strong> {f.remediation}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
        </>
      )}
    </div>
  );
}

/* ==================== 4. DATABASE SECURITY VIEW ==================== */
export function DatabaseView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [dbEngine, setDbEngine] = useState("MySQL 8.0");
  const [host, setHost] = useState("db.internal.example");
  const [port, setPort] = useState(3306);
  const [publiclyAccessible, setPubliclyAccessible] = useState(false);
  const [tlsEnforced, setTlsEnforced] = useState(false);
  const [excessiveGrants, setExcessiveGrants] = useState(true);
  const [encryptedBackups, setEncryptedBackups] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);

  const { data: dbFindings = [] } = useQuery({
    queryKey: ["findings", activeOrgId, "database_audit"],
    queryFn: () => api.listFindings(activeOrgId!, token!, "database_audit"),
    enabled: Boolean(token && activeOrgId),
  });

  const auditMut = useMutation({
    mutationFn: () =>
      api.runDatabaseAudit(
        activeOrgId!,
        {
          db_engine: dbEngine,
          host,
          port,
          publicly_accessible: publiclyAccessible,
          tls_enforced: tlsEnforced,
          excessive_root_grants: excessiveGrants,
          encrypted_backups: encryptedBackups,
        },
        token!,
      ),
    onSuccess: (res) => {
      setMsg(`Metadata audit ${res.scan_run.correlation_id} completed (${res.findings.length} finding(s)).`);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-[#0f2136]">Read-Only Database Metadata Audit</h3>
          <p className="text-xs text-slate-500">
            Algorithm 5: Evaluates privileges, TLS, public exposure, and backups without extracting production rows.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <select
            value={dbEngine}
            onChange={(e) => setDbEngine(e.target.value)}
            className="px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
          >
            <option>MySQL 8.0</option>
            <option>MariaDB 11.4</option>
            <option>PostgreSQL 16</option>
          </select>
          <input
            value={host}
            onChange={(e) => setHost(e.target.value)}
            className="px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
          <input
            type="number"
            value={port}
            onChange={(e) => setPort(Number(e.target.value))}
            className="px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs text-slate-700">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={publiclyAccessible}
              onChange={(e) => setPubliclyAccessible(e.target.checked)}
            />
            Database port publicly reachable (0.0.0.0/0)
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={tlsEnforced}
              onChange={(e) => setTlsEnforced(e.target.checked)}
            />
            TLS / require_secure_transport enforced
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={excessiveGrants}
              onChange={(e) => setExcessiveGrants(e.target.checked)}
            />
            Application user has SUPER / ALL PRIVILEGES
          </label>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={encryptedBackups}
              onChange={(e) => setEncryptedBackups(e.target.checked)}
            />
            Automated backups encrypted at rest (KMS)
          </label>
        </div>

        <button
          onClick={() => auditMut.mutate()}
          disabled={auditMut.isPending}
          className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-sm font-semibold hover:bg-[#1a3552]"
        >
          Run Database Security Audit
        </button>

        {msg && <div className="text-xs text-emerald-700">{msg}</div>}
      </div>

      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
        <h3 className="text-sm font-semibold text-[#0f2136]">Database Findings ({dbFindings.length})</h3>
        {dbFindings.map((f) => (
          <div key={f.id} className="p-3.5 rounded-lg border border-slate-200 flex items-start justify-between gap-4">
            <div>
              <div className="font-semibold text-sm text-[#0f2136]">{f.title}</div>
              <div className="text-xs text-slate-500 mt-0.5">{f.sanitized_evidence}</div>
              <div className="text-xs text-emerald-700 mt-1">{f.remediation}</div>
            </div>
            <SeverityBadge severity={f.severity} />
          </div>
        ))}
      </div>
    </div>
  );
}

/* ==================== 5. CMS & WEB (SCA / SBOM) VIEW ==================== */
export function CmsWebView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [name, setName] = useState("Elementor");
  const [version, setVersion] = useState("3.20.0");
  const [compType, setCompType] = useState("plugin");

  const { data: components = [] } = useQuery({
    queryKey: ["components", activeOrgId],
    queryFn: () => api.listComponents(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const addMut = useMutation({
    mutationFn: () =>
      api.addComponent(
        activeOrgId!,
        { component_type: compType, name, installed_version: version },
        token!,
      ),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["components", activeOrgId] });
    },
  });

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          addMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
      >
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Type</label>
          <select
            value={compType}
            onChange={(e) => setCompType(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
          >
            <option value="cms_core">CMS Core</option>
            <option value="plugin">Plugin</option>
            <option value="theme">Theme</option>
            <option value="package">App Package</option>
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Component Name</label>
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="WordPress, WooCommerce, Elementor..."
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Installed Version</label>
          <input
            required
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-sm font-semibold hover:bg-[#1a3552]"
        >
          Check &amp; Inventory
        </button>
      </form>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
            <tr>
              <th className="px-5 py-3">Component</th>
              <th className="px-5 py-3">Type</th>
              <th className="px-5 py-3">Installed</th>
              <th className="px-5 py-3">Patched</th>
              <th className="px-5 py-3">Advisory Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {components.map((c) => (
              <tr key={c.id}>
                <td className="px-5 py-3.5 font-semibold text-[#0f2136]">{c.name}</td>
                <td className="px-5 py-3.5 text-slate-500 capitalize">
                  {c.component_type.replace("_", " ")}
                </td>
                <td className="px-5 py-3.5 font-mono text-xs">{c.installed_version}</td>
                <td className="px-5 py-3.5 font-mono text-xs text-slate-500">
                  {c.patched_version || "—"}
                </td>
                <td className="px-5 py-3.5">
                  {c.is_vulnerable ? (
                    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-red-100 text-red-800 border border-red-200">
                      <ShieldAlert className="w-3.5 h-3.5" /> Vulnerable ({c.advisory_ref})
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Up to date
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ==================== 6. THREATS & FINDINGS TRIAGE VIEW ==================== */
export function ThreatsView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [search, setSearch] = useState("");
  const [sevFilter, setSevFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");

  const { data: findings = [] } = useQuery({
    queryKey: ["findings", activeOrgId],
    queryFn: () => api.listFindings(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const filteredFindings = findings.filter((f) => {
    if (sevFilter !== "all" && f.severity !== sevFilter) return false;
    if (statusFilter !== "all" && f.status !== statusFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        f.title.toLowerCase().includes(q) ||
        (f.location || "").toLowerCase().includes(q) ||
        (f.category || "").toLowerCase().includes(q)
      );
    }
    return true;
  });

  const { data: events = [] } = useQuery({
    queryKey: ["events", activeOrgId],
    queryFn: () => api.listEvents(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const statusMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.updateFindingStatus(activeOrgId!, id, status, token!),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["audit-logs", activeOrgId] });
    },
  });

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-[#0f2136]">
            Vulnerability Findings Triage ({filteredFindings.length} / {findings.length})
          </h3>
          <div className="flex flex-wrap gap-2 text-xs">
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search title, file, domain..."
              className="px-3 py-1.5 border border-slate-300 rounded-lg"
            />
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="px-2.5 py-1.5 border border-slate-300 rounded-lg bg-white"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="px-2.5 py-1.5 border border-slate-300 rounded-lg bg-white"
            >
              <option value="all">All Statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="in_progress">In progress</option>
              <option value="fixed">Fixed</option>
              <option value="verified">Verified</option>
            </select>
          </div>
        </div>
        <div className="divide-y divide-slate-100">
          {filteredFindings.map((f) => (
            <div key={f.id} className="p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <SeverityBadge severity={f.severity} />
                  <span className="font-semibold text-sm text-[#0f2136]">{f.title}</span>
                  <span className="text-xs font-mono text-slate-500">
                    P={f.priority_score}/10 • {f.detection_method}
                  </span>
                </div>
                <div className="text-xs text-slate-500">{f.location}</div>
                <div className="text-xs text-slate-600">{f.sanitized_evidence}</div>
              </div>
              <select
                value={f.status}
                onChange={(e) => statusMut.mutate({ id: f.id, status: e.target.value })}
                className="px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-lg bg-white shrink-0"
              >
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="in_progress">In progress</option>
                <option value="fixed">Fixed</option>
                <option value="verified">Verified</option>
                <option value="false_positive">False positive</option>
                <option value="accepted_risk">Accepted risk</option>
              </select>
            </div>
          ))}
        </div>
      </div>

      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
        <h3 className="text-sm font-semibold text-[#0f2136]">
          Threat Indicators &amp; Anomaly Events ({events.length})
        </h3>
        {events.map((ev) => (
          <div key={ev.id} className="p-3.5 rounded-lg border border-slate-200 bg-slate-50/70 flex items-start justify-between gap-4">
            <div>
              <div className="text-sm font-semibold text-[#0f2136]">{ev.summary}</div>
              <div className="text-xs text-slate-500 font-mono mt-0.5">{ev.redacted_payload}</div>
            </div>
            <SeverityBadge severity={ev.severity} />
          </div>
        ))}
      </div>
    </div>
  );
}

/* ==================== 7. REPORTS & SCAN HISTORY VIEW ==================== */
export function ReportsView() {
  const { token, activeOrgId } = useAuthStore();

  const { data: report } = useQuery({
    queryKey: ["report", activeOrgId],
    queryFn: () => api.getExecutiveReport(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const { data: scans = [] } = useQuery({
    queryKey: ["scans", activeOrgId],
    queryFn: () => api.listScans(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const { data: findings = [] } = useQuery({
    queryKey: ["findings", activeOrgId],
    queryFn: () => api.listFindings(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  function downloadFile(content: string, filename: string, mime: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadJson() {
    if (!report) return;
    downloadFile(
      JSON.stringify({ report, findings, scans }, null, 2),
      `securescan-report-${new Date().toISOString().slice(0, 10)}.json`,
      "application/json",
    );
  }

  function downloadMarkdown() {
    if (!report) return;
    const lines = [
      `# SecureScan Executive & Technical Report`,
      `Generated: ${report.generated_at}`,
      ``,
      `## Posture Summary`,
      `- **Priority Score:** ${report.overview.priority_score}/100`,
      `- **Websites:** ${report.overview.websites_count} (${report.overview.verified_websites_count} verified)`,
      `- **Servers:** ${report.overview.servers_count}`,
      `- **Open Findings:** ${report.open_findings} | **Remediated:** ${report.remediated_findings}`,
      `- **Vulnerable Components:** ${report.vulnerable_components}`,
      ``,
      `## Findings (${findings.length})`,
      ...findings.map(
        (f) =>
          `- **[${f.severity.toUpperCase()} | P=${f.priority_score}]** ${f.title} (${f.cwe_id || "N/A"}) — Status: \`${f.status}\` — Location: \`${f.location || "N/A"}\``,
      ),
    ];
    downloadFile(
      lines.join("\n"),
      `securescan-report-${new Date().toISOString().slice(0, 10)}.md`,
      "text/markdown",
    );
  }

  function downloadCsv() {
    const header = "Severity,Priority,Status,Category,CWE,Title,Location\n";
    const rows = findings
      .map((f) =>
        [f.severity, f.priority_score, f.status, f.category, f.cwe_id || "", f.title, f.location || ""]
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(","),
      )
      .join("\n");
    downloadFile(
      header + rows,
      `securescan-findings-${new Date().toISOString().slice(0, 10)}.csv`,
      "text/csv",
    );
  }

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-xl border border-slate-200 p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h3 className="text-base font-semibold text-[#0f2136]">Executive &amp; Technical Security Report</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Priority score: <strong>{report?.overview.priority_score ?? "—"}/100</strong> • Open findings:{" "}
            <strong>{report?.open_findings ?? 0}</strong> • Remediated:{" "}
            <strong>{report?.remediated_findings ?? 0}</strong> • Vulnerable components:{" "}
            <strong>{report?.vulnerable_components ?? 0}</strong>
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={downloadJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#0f2136] text-white text-xs font-semibold hover:bg-[#1a3552]"
          >
            <Download className="w-3.5 h-3.5" /> JSON
          </button>
          <button
            onClick={downloadMarkdown}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1d9a82] text-white text-xs font-semibold hover:bg-[#17826d]"
          >
            <Download className="w-3.5 h-3.5" /> Markdown
          </button>
          <button
            onClick={downloadCsv}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-300 text-slate-700 text-xs font-semibold hover:bg-slate-50"
          >
            <Download className="w-3.5 h-3.5" /> CSV
          </button>
          <button
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-300 text-slate-700 text-xs font-semibold hover:bg-slate-50"
          >
            Print / PDF
          </button>
        </div>
      </div>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-[#0f2136]">Scan Runs History ({scans.length})</h3>
        </div>
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
            <tr>
              <th className="px-5 py-3">Correlation ID</th>
              <th className="px-5 py-3">Status</th>
              <th className="px-5 py-3">Coverage Notes</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {scans.map((s) => (
              <tr key={s.id}>
                <td className="px-5 py-3.5 font-mono text-xs text-[#0f2136]">{s.correlation_id}</td>
                <td className="px-5 py-3.5">
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200 capitalize">
                    {s.status}
                  </span>
                </td>
                <td className="px-5 py-3.5 text-xs text-slate-600">{s.coverage_notes}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* ==================== 8. TEAM, MFA & AUDIT LOGS VIEW ==================== */
export function SettingsView() {
  const { token, activeOrgId, user, setUser } = useAuthStore();
  const qc = useQueryClient();
  const [mfaSecret, setMfaSecret] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState("");
  const [mfaMsg, setMfaMsg] = useState<string | null>(null);

  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState("security_admin");
  const [memberMsg, setMemberMsg] = useState<string | null>(null);

  const addMemberMut = useMutation({
    mutationFn: () =>
      api.addMember(
        activeOrgId!,
        { email: newEmail, full_name: newName, password: newPassword, role: newRole },
        token!,
      ),
    onSuccess: (created) => {
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setMemberMsg(`Added ${created.email} with role '${created.role}'.`);
      qc.invalidateQueries({ queryKey: ["members", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["audit-logs", activeOrgId] });
    },
    onError: (err: any) => setMemberMsg(`Error: ${err.message}`),
  });

  const { data: members = [] } = useQuery({
    queryKey: ["members", activeOrgId],
    queryFn: () => api.listMembers(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const { data: auditLogs = [] } = useQuery({
    queryKey: ["audit-logs", activeOrgId],
    queryFn: () => api.listAuditLogs(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  async function startMfaSetup() {
    const res = await api.mfaSetup(token!);
    setMfaSecret(res.secret);
    setMfaMsg("Add this TOTP secret to your authenticator app, then enter the 6-digit code to enable MFA.");
  }

  async function confirmMfa() {
    try {
      const updated = await api.mfaEnable(totpCode, token!);
      setUser(updated);
      setMfaSecret(null);
      setTotpCode("");
      setMfaMsg("MFA enabled successfully on your account.");
    } catch (err: any) {
      setMfaMsg(err.message);
    }
  }

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-[#0f2136] flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#1d9a82]" /> Multi-Factor Authentication (TOTP)
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Status: <strong>{user?.mfa_enabled ? "Enabled" : "Not enabled"}</strong>
            </p>
          </div>
          {!user?.mfa_enabled && !mfaSecret && (
            <button
              onClick={startMfaSetup}
              className="px-3 py-1.5 rounded-lg bg-[#0f2136] text-white text-xs font-semibold"
            >
              Setup MFA
            </button>
          )}
        </div>
        {mfaSecret && (
          <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 space-y-3">
            <div className="text-xs font-mono text-[#0f2136]">TOTP Secret: {mfaSecret}</div>
            <div className="flex gap-2">
              <input
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="Enter 6-digit code"
                className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg"
              />
              <button
                onClick={confirmMfa}
                className="px-3 py-1.5 rounded-lg bg-[#1d9a82] text-white text-xs font-semibold"
              >
                Verify &amp; Enable
              </button>
            </div>
          </div>
        )}
        {mfaMsg && <div className="text-xs text-emerald-700">{mfaMsg}</div>}
      </div>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-[#0f2136]">Organization Members &amp; RBAC</h3>
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            addMemberMut.mutate();
          }}
          className="p-4 bg-slate-50/70 border-b border-slate-200 grid grid-cols-1 md:grid-cols-5 gap-2.5 items-end"
        >
          <input
            type="email"
            required
            value={newEmail}
            onChange={(e) => setNewEmail(e.target.value)}
            placeholder="dev@company.com"
            className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          />
          <input
            required
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="Full Name"
            className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          />
          <input
            type="password"
            required
            minLength={10}
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="Temp password (10+ chars)"
            className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          />
          <select
            value={newRole}
            onChange={(e) => setNewRole(e.target.value)}
            className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg bg-white"
          >
            <option value="security_admin">Security Admin</option>
            <option value="developer">Developer</option>
            <option value="viewer">Viewer</option>
            <option value="owner">Owner</option>
          </select>
          <button
            type="submit"
            disabled={addMemberMut.isPending}
            className="px-3 py-1.5 rounded-lg bg-[#0f2136] hover:bg-[#1a3552] text-white text-xs font-semibold"
          >
            + Add Member
          </button>
        </form>
        {memberMsg && (
          <div className="px-5 py-2 text-xs bg-emerald-50 text-emerald-800 border-b border-emerald-200">
            {memberMsg}
          </div>
        )}
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
            <tr>
              <th className="px-5 py-3">Member</th>
              <th className="px-5 py-3">Email</th>
              <th className="px-5 py-3">Role</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {members.map((m) => (
              <tr key={m.user_id}>
                <td className="px-5 py-3 font-semibold text-[#0f2136]">{m.full_name}</td>
                <td className="px-5 py-3 text-slate-600">{m.email}</td>
                <td className="px-5 py-3">
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-slate-100 text-slate-700 capitalize">
                    {m.role.replace("_", " ")}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-[#0f2136]">Redacted Audit Logs ({auditLogs.length})</h3>
        </div>
        <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto">
          {auditLogs.map((a) => (
            <div key={a.id} className="px-5 py-3 text-xs flex items-center justify-between gap-4">
              <div>
                <span className="font-mono font-semibold text-[#0f2136]">{a.action}</span>
                <span className="text-slate-500"> — {a.details_redacted}</span>
              </div>
              <span className="text-slate-400 shrink-0">
                {new Date(a.created_at).toLocaleString()}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
