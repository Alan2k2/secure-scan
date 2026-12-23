import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  CheckCircle2,
  FileSearch,
  KeyRound,
  PackageSearch,
  Play,
  ShieldAlert,
  Terminal,
  Upload,
} from "lucide-react";
import { api, type WebsiteItem } from "../lib/api";
import { useAuthStore } from "../store/authStore";

/* ==================== WEBSITES SUB-MODULE: SENSITIVE FILE EXPOSURE AUDITOR ==================== */
export function WebsiteExposureSubModule({ websites }: { websites: WebsiteItem[] }) {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const verified = websites.filter((w) => w.verification_status === "verified");
  const [siteId, setSiteId] = useState("");
  const activeId = siteId || verified[0]?.id || "";
  const [res, setRes] = useState<any | null>(null);

  const mut = useMutation({
    mutationFn: () => api.runExposureAudit(activeOrgId!, activeId, token!),
    onSuccess: (data) => {
      setRes(data);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  return (
    <div className="space-y-4">
      <div className="bg-white rounded-xl border border-slate-200 p-5 flex flex-col sm:flex-row gap-3 items-end">
        <div className="flex-1 w-full">
          <label className="block text-xs font-medium text-slate-600 mb-1">
            Verified Website (Probes /.env, /.git/HEAD, /wp-config.php.bak, /backup.sql, /phpinfo.php, /debug.log, /xmlrpc.php)
          </label>
          <select
            value={activeId}
            onChange={(e) => setSiteId(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
          >
            {verified.length === 0 ? (
              <option value="">No verified websites available</option>
            ) : (
              verified.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.domain} ({w.base_url})
                </option>
              ))
            )}
          </select>
        </div>
        <button
          type="button"
          disabled={!activeId || mut.isPending}
          onClick={() => mut.mutate()}
          className="px-5 py-2 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2 disabled:opacity-50 shrink-0"
        >
          <FileSearch className="w-4 h-4" />
          {mut.isPending ? "Probing Sensitive Paths..." : "Run Sensitive File Exposure Audit"}
        </button>
      </div>

      {mut.isError && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
          {(mut.error as Error)?.message}
        </div>
      )}

      {res && (
        <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between text-xs">
            <span className="font-semibold text-[#0f2136]">
              Exposure Results for {res.base_url} ({res.findings.length} exposed)
            </span>
            <span className="text-slate-500">Non-destructive GET check</span>
          </div>
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase">
              <tr>
                <th className="px-5 py-2.5">Path</th>
                <th className="px-5 py-2.5">Check</th>
                <th className="px-5 py-2.5">HTTP</th>
                <th className="px-5 py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {res.checks.map((c: any) => (
                <tr key={c.path}>
                  <td className="px-5 py-2.5 font-mono font-semibold text-[#0f2136]">{c.path}</td>
                  <td className="px-5 py-2.5 text-slate-600">{c.label}</td>
                  <td className="px-5 py-2.5 font-mono">{c.status_code ?? "Err"}</td>
                  <td className="px-5 py-2.5">
                    {c.exposed ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-red-100 text-red-800 font-semibold">
                        <ShieldAlert className="w-3 h-3" /> EXPOSED ({c.severity})
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 font-medium">
                        <CheckCircle2 className="w-3 h-3" /> Protected
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/* ==================== SERVERS SUB-MODULE: LIVE SSH LOG, CRON & HEALTH INSPECTOR ==================== */
export function ServerLogHealthSubModule() {
  const { token, activeOrgId } = useAuthStore();
  const [sshTarget, setSshTarget] = useState("");
  const [password, setPassword] = useState("");
  const [res, setRes] = useState<any | null>(null);

  const mut = useMutation({
    mutationFn: () =>
      api.runSshLogCheck(
        activeOrgId!,
        { ssh_target: sshTarget, auth_method: "password", password },
        token!,
      ),
    onSuccess: (data) => {
      setRes(data);
      setPassword("");
    },
  });

  return (
    <div className="space-y-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          mut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-3 gap-3 items-end"
      >
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">SSH Target</label>
          <input
            required
            value={sshTarget}
            onChange={(e) => setSshTarget(e.target.value)}
            placeholder="ssh root@187.127.139.27"
            className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">SSH Password (ephemeral)</label>
          <input
            type="password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter SSH password"
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          disabled={mut.isPending}
          className="px-4 py-2 rounded-lg bg-[#0f2136] hover:bg-[#1a3552] text-white text-sm font-semibold inline-flex items-center justify-center gap-2"
        >
          <Activity className="w-4 h-4 text-teal-300" />
          {mut.isPending ? "Inspecting Server..." : "Inspect Logs, Crons & Health"}
        </button>
      </form>

      {res && !res.connected && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">{res.error}</div>
      )}

      {res && res.connected && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2">
            <div className="font-semibold text-[#0f2136]">Uptime, Memory &amp; Disk ({res.hostname})</div>
            <pre className="bg-slate-50 p-2.5 rounded font-mono text-[11px] overflow-x-auto">{res.uptime_health}</pre>
            <pre className="bg-slate-50 p-2.5 rounded font-mono text-[11px] overflow-x-auto">
              {(res.disk_usage || []).join("\n")}
            </pre>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2">
            <div className="font-semibold text-[#0f2136]">Running Web &amp; DB Services</div>
            <pre className="bg-slate-950 text-emerald-200 p-2.5 rounded font-mono text-[11px] overflow-x-auto max-h-44">
              {res.running_services?.length ? res.running_services.join("\n") : "No matching processes"}
            </pre>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2">
            <div className="font-semibold text-red-800">
              Recent Failed SSH Brute-Force Attempts ({res.failed_ssh_logins?.length ?? 0})
            </div>
            <pre className="bg-red-950 text-red-100 p-2.5 rounded font-mono text-[11px] overflow-x-auto max-h-48">
              {res.failed_ssh_logins?.length ? res.failed_ssh_logins.join("\n") : "No failed SSH auth lines found."}
            </pre>
          </div>
          <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-2">
            <div className="font-semibold text-[#0f2136]">
              Scheduled Cron Jobs (Persistence Check — {res.cron_jobs?.length ?? 0})
            </div>
            <pre className="bg-slate-950 text-amber-200 p-2.5 rounded font-mono text-[11px] overflow-x-auto max-h-48">
              {res.cron_jobs?.length ? res.cron_jobs.join("\n") : "No active cron entries found."}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

/* ==================== SOURCE CODE SUB-MODULE: DEPENDENCY SCA / SBOM SCANNER ==================== */
const SAMPLE_COMPOSER = `{
  "require": {
    "php": "^8.2",
    "laravel/framework": "11.20.0",
    "symfony/http-foundation": "7.1.2",
    "guzzlehttp/guzzle": "7.5.0"
  }
}`;

export function DependencyScaSubModule() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [manifestType, setManifestType] = useState("composer.json");
  const [content, setContent] = useState(SAMPLE_COMPOSER);
  const [res, setRes] = useState<any | null>(null);

  const mut = useMutation({
    mutationFn: () => api.runDependencyScan(activeOrgId!, { manifest_type: manifestType, content }, token!),
    onSuccess: (data) => {
      setRes(data);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.name.includes("package")) setManifestType("package.json");
    else if (file.name.includes("requirements")) setManifestType("requirements.txt");
    else setManifestType("composer.json");
    file.text().then(setContent);
  }

  return (
    <div className="space-y-4">
      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex items-end gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Manifest Format</label>
              <select
                value={manifestType}
                onChange={(e) => setManifestType(e.target.value)}
                className="px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
              >
                <option value="composer.json">PHP — composer.json</option>
                <option value="package.json">Node.js — package.json</option>
                <option value="requirements.txt">Python — requirements.txt</option>
              </select>
            </div>
            <label className="cursor-pointer px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5" /> Upload Manifest
              <input type="file" accept=".json,.txt" onChange={handleFileUpload} className="hidden" />
            </label>
          </div>
          <button
            type="button"
            disabled={mut.isPending}
            onClick={() => mut.mutate()}
            className="px-5 py-2 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2"
          >
            <PackageSearch className="w-4 h-4" />
            {mut.isPending ? "Checking Advisories..." : "Scan Dependencies (SCA / SBOM)"}
          </button>
        </div>

        <textarea
          rows={8}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          className="w-full font-mono text-xs bg-slate-950 text-sky-200 p-4 rounded-lg border border-slate-700"
        />
      </div>

      {res && (
        <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 text-xs font-semibold text-[#0f2136]">
            SBOM Inventory: {res.total_packages} package(s) scanned • {res.vulnerable_count} vulnerable
          </div>
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase">
              <tr>
                <th className="px-5 py-2.5">Package</th>
                <th className="px-5 py-2.5">Installed</th>
                <th className="px-5 py-2.5">Patched</th>
                <th className="px-5 py-2.5">Advisory</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {res.packages.map((p: any) => (
                <tr key={p.name}>
                  <td className="px-5 py-2.5 font-mono font-semibold text-[#0f2136]">{p.name}</td>
                  <td className="px-5 py-2.5 font-mono">{p.installed_version}</td>
                  <td className="px-5 py-2.5 font-mono text-slate-500">{p.patched_version || "—"}</td>
                  <td className="px-5 py-2.5">
                    {p.is_vulnerable ? (
                      <span className="px-2 py-0.5 rounded-full bg-red-100 text-red-800 font-semibold">
                        Vulnerable ({p.advisory_ref})
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 font-medium">
                        Clean / No Advisory
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/* ==================== SOURCE CODE SUB-MODULE: .ENV & SECRETS ENTROPY AUDITOR ==================== */
export function SecretsEntropySubModule() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [content, setContent] = useState(
    `APP_ENV=production\nAPP_DEBUG=true\nINTERNAL_API_TOKEN="example_high_entropy_token_9x8w7v6u5t4s3r2q1p"\nDB_PASSWORD="replace_with_vault_secret_value"\n`,
  );
  const [res, setRes] = useState<any | null>(null);

  const mut = useMutation({
    mutationFn: () =>
      api.runCodeScan(activeOrgId!, { filename: ".env", language: "env", code: content }, token!),
    onSuccess: (data) => {
      setRes(data);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  return (
    <div className="space-y-4">
      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-[#0f2136] flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[#1d9a82]" /> .env &amp; Config Secret Entropy Auditor
            </h3>
            <p className="text-xs text-slate-500">
              Combines credential format matching + Shannon entropy H(X) with automatic secret masking.
            </p>
          </div>
          <button
            type="button"
            disabled={mut.isPending}
            onClick={() => mut.mutate()}
            className="px-4 py-2 rounded-lg bg-[#0f2136] hover:bg-[#1a3552] text-white text-xs font-semibold inline-flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" /> Audit Secrets
          </button>
        </div>
        <textarea
          rows={7}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          className="w-full font-mono text-xs bg-slate-950 text-amber-200 p-4 rounded-lg border border-slate-700"
        />
      </div>

      {res && (
        <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2 text-xs">
          <div className="font-semibold text-[#0f2136] flex items-center gap-2">
            <Terminal className="w-4 h-4 text-[#1d9a82]" /> Masked Findings ({res.findings.length})
          </div>
          {res.findings.map((f: any) => (
            <div key={f.id} className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-1">
              <div className="font-semibold text-[#0f2136]">
                {f.title} ({f.cwe_id}) — P={f.priority_score}/10
              </div>
              <div className="font-mono text-slate-700">{f.sanitized_evidence}</div>
              <div className="text-emerald-800">{f.remediation}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
