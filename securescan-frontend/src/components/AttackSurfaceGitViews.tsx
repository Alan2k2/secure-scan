import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  GitBranch,
  Globe2,
  ShieldAlert,
} from "lucide-react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

/* ==================== 1. ATTACK SURFACE & SUBDOMAIN DISCOVERY ==================== */
export function AttackSurfaceView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [rootDomain, setRootDomain] = useState("nubicus.com");
  const [res, setRes] = useState<any | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const { data: tracked = [] } = useQuery({
    queryKey: ["websites", activeOrgId],
    queryFn: () => api.listWebsites(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });
  const trackedSet = new Set(tracked.map((w) => w.domain.toLowerCase()));

  const scanMut = useMutation({
    mutationFn: () => api.runSubdomainScan(activeOrgId!, rootDomain, token!),
    onSuccess: (data) => {
      setRes(data);
      setMsg(null);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const trackMut = useMutation({
    mutationFn: (domains: string[]) =>
      api.bulkCreateWebsites(
        activeOrgId!,
        {
          domains: domains.map((d) => ({
            domain: d,
            base_url: `https://${d}`,
            detected_framework: "Subdomain Discovery",
          })),
          auto_verify: true,
        },
        token!,
      ),
    onSuccess: (r) => {
      setMsg(`Tracked & verified ${r.created} subdomain(s) in Websites (${r.already_tracked} already tracked).`);
      qc.invalidateQueries({ queryKey: ["websites", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          scanMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 flex flex-col sm:flex-row gap-3 items-end"
      >
        <div className="flex-1 w-full">
          <label className="block text-xs font-medium text-slate-600 mb-1">
            Root Domain (Certificate Transparency crt.sh + Live DNS Subdomain Discovery)
          </label>
          <input
            required
            value={rootDomain}
            onChange={(e) => setRootDomain(e.target.value)}
            placeholder="example.com"
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          disabled={scanMut.isPending}
          className="px-5 py-2 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2 shrink-0"
        >
          <Globe2 className="w-4 h-4" />
          {scanMut.isPending ? "Discovering..." : "Discover Attack Surface"}
        </button>
      </form>

      {msg && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">{msg}</div>
      )}

      {res && (
        <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-[#0f2136]">
              Live Subdomains for {res.root_domain} ({res.subdomains.length})
            </h3>
            {res.subdomains.length > 0 && (
              <button
                type="button"
                onClick={() => trackMut.mutate(res.subdomains.map((s: any) => s.subdomain))}
                className="px-3 py-1.5 rounded-lg bg-[#0f2136] text-white text-xs font-semibold hover:bg-[#1a3552]"
              >
                Track &amp; Verify All ({res.subdomains.length})
              </button>
            )}
          </div>
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase">
              <tr>
                <th className="px-5 py-2.5">Subdomain</th>
                <th className="px-5 py-2.5">Resolved IPs</th>
                <th className="px-5 py-2.5">Source / Risk</th>
                <th className="px-5 py-2.5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {res.subdomains.map((s: any) => {
                const isTracked = trackedSet.has(s.subdomain.toLowerCase());
                return (
                  <tr key={s.subdomain}>
                    <td className="px-5 py-2.5 font-mono font-semibold text-[#0f2136]">{s.subdomain}</td>
                    <td className="px-5 py-2.5 font-mono text-slate-600">{s.ips.join(", ")}</td>
                    <td className="px-5 py-2.5">
                      {s.risky ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-100 text-amber-800 font-semibold">
                          <ShieldAlert className="w-3 h-3" /> Sensitive ({s.source})
                        </span>
                      ) : (
                        <span className="text-slate-500">{s.source}</span>
                      )}
                    </td>
                    <td className="px-5 py-2.5 text-right">
                      {isTracked ? (
                        <span className="inline-flex items-center gap-1 text-emerald-700 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Tracked
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => trackMut.mutate([s.subdomain])}
                          className="px-2.5 py-1 rounded bg-[#1d9a82] text-white font-semibold hover:bg-[#17826d]"
                        >
                          + Track
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/* ==================== 2. GIT REPOSITORY SECURITY SCANNER ==================== */
export function GitRepoScannerView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [repoUrl, setRepoUrl] = useState("");
  const [res, setRes] = useState<any | null>(null);

  const scanMut = useMutation({
    mutationFn: () => api.runGitRepoScan(activeOrgId!, repoUrl, token!),
    onSuccess: (data) => {
      setRes(data);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["audit-logs", activeOrgId] });
    },
  });

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          scanMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 flex flex-col sm:flex-row gap-3 items-end"
      >
        <div className="flex-1 w-full">
          <label className="block text-xs font-medium text-slate-600 mb-1">
            Public HTTPS Git Repository URL (Shallow read-only clone — SAST, Secrets, Malware &amp; SCA; temp dir deleted after scan)
          </label>
          <input
            required
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            placeholder="https://github.com/owner/repository.git"
            className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          disabled={scanMut.isPending}
          className="px-5 py-2 rounded-lg bg-[#0f2136] hover:bg-[#1a3552] text-white text-sm font-semibold inline-flex items-center gap-2 shrink-0"
        >
          <GitBranch className="w-4 h-4 text-teal-300" />
          {scanMut.isPending ? "Cloning & Scanning..." : "Scan Git Repository"}
        </button>
      </form>

      {res && !res.cloned && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
          {res.error || "Could not clone repository"}
        </div>
      )}

      {res && res.cloned && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200 p-5 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div>
              <div className="font-mono font-bold text-sm text-[#0f2136]">{res.repo_url}</div>
              <div className="text-slate-500 mt-0.5">
                Files scanned: <strong>{res.files_scanned}</strong> • Frameworks:{" "}
                <strong>{res.frameworks.join(", ")}</strong> • Temporary clone disposed
              </div>
            </div>
            <span className="px-3 py-1 rounded-full bg-amber-100 text-amber-900 font-semibold">
              {res.findings.length} Finding(s)
            </span>
          </div>

          <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2 text-xs">
            {res.findings.length === 0 ? (
              <div className="text-emerald-700 flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4" /> No SAST, secret, malware, or vulnerable dependency issues flagged!
              </div>
            ) : (
              res.findings.map((f: any) => (
                <div key={f.id} className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-sm text-[#0f2136]">
                      {f.title} ({f.cwe_id || "SAST"})
                    </span>
                    <span className="font-mono text-xs font-semibold uppercase text-red-700">{f.severity}</span>
                  </div>
                  <div className="font-mono text-slate-500">{f.location}</div>
                  <div className="text-slate-700">{f.sanitized_evidence}</div>
                  <div className="text-emerald-800">
                    <strong>Fix:</strong> {f.remediation}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
