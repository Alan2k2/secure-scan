import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bug,
  CalendarClock,
  CheckCircle2,
  KeyRound,
  Pause,
  Play,
  Plus,
  ShieldAlert,
  Sliders,
  Terminal,
  Trash2,
  Upload,
  Webhook,
} from "lucide-react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

function SevPill({ severity }: { severity: string }) {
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

/* ==================== SSL / TLS & DNS INSPECTOR ==================== */
export function SslDnsView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [domain, setDomain] = useState("example.com");
  const [result, setResult] = useState<any | null>(null);

  const scanMut = useMutation({
    mutationFn: () => api.runSslDnsScan(activeOrgId!, domain, token!),
    onSuccess: (res) => {
      setResult(res);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["scans", activeOrgId] });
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
            Authorized Domain to Inspect (Live TLS Handshake + DNS SPF/DMARC/CAA)
          </label>
          <input
            required
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          disabled={scanMut.isPending}
          className="px-5 py-2 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2 shrink-0"
        >
          <KeyRound className="w-4 h-4" />
          {scanMut.isPending ? "Inspecting..." : "Run SSL & DNS Audit"}
        </button>
      </form>

      {scanMut.isError && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
          {(scanMut.error as Error)?.message || "Scan failed"}
        </div>
      )}

      {result && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="bg-white rounded-xl border border-slate-200 p-4">
              <div className="text-xs text-slate-500">TLS Protocol &amp; Issuer</div>
              <div className="mt-1 font-bold text-[#0f2136]">
                {result.tls_supported ? `${result.tls_version} (${result.cert_issuer || "CA"})` : "Unavailable"}
              </div>
              <div className="text-xs text-slate-500 mt-1">Subject: {result.cert_subject || "—"}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 p-4">
              <div className="text-xs text-slate-500">Certificate Expiry</div>
              <div className="mt-1 font-bold text-[#1d9a82]">
                {result.days_until_expiry != null ? `${result.days_until_expiry} days left` : "—"}
              </div>
              <div className="text-xs text-slate-500 mt-1 truncate">{result.cert_expires_at || "—"}</div>
            </div>
            <div className="bg-white rounded-xl border border-slate-200 p-4">
              <div className="text-xs text-slate-500">DNS Email &amp; CA Guards</div>
              <div className="mt-1 flex flex-wrap gap-1.5 text-xs">
                <span className={`px-2 py-0.5 rounded-full font-medium ${result.spf_record ? "bg-emerald-100 text-emerald-800" : "bg-amber-100 text-amber-800"}`}>
                  SPF: {result.spf_record ? "Present" : "Missing"}
                </span>
                <span className={`px-2 py-0.5 rounded-full font-medium ${result.dmarc_record ? "bg-emerald-100 text-emerald-800" : "bg-amber-100 text-amber-800"}`}>
                  DMARC: {result.dmarc_record ? "Present" : "Missing"}
                </span>
                <span className={`px-2 py-0.5 rounded-full font-medium ${result.caa_records?.length ? "bg-emerald-100 text-emerald-800" : "bg-slate-100 text-slate-700"}`}>
                  CAA: {result.caa_records?.length ? "Present" : "None"}
                </span>
              </div>
            </div>
          </div>

          <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2 text-xs">
            <h3 className="text-sm font-semibold text-[#0f2136]">DNS Records Snapshot</h3>
            <div><strong>A:</strong> {result.a_records?.join(", ") || "None"}</div>
            <div><strong>MX:</strong> {result.mx_records?.join(", ") || "None"}</div>
            <div><strong>SPF:</strong> <span className="font-mono">{result.spf_record || "Not configured"}</span></div>
            <div><strong>DMARC:</strong> <span className="font-mono">{result.dmarc_record || "Not configured"}</span></div>
            <div><strong>CAA:</strong> <span className="font-mono">{result.caa_records?.join("; ") || "Not configured"}</span></div>
          </div>

          {result.findings?.length > 0 && (
            <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
              <h3 className="text-sm font-semibold text-[#0f2136]">Findings Recorded ({result.findings.length})</h3>
              {result.findings.map((f: any) => (
                <div key={f.id} className="p-3 rounded-lg border border-slate-200 bg-slate-50/70 flex justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm text-[#0f2136]">{f.title}</div>
                    <div className="text-xs text-slate-600 mt-0.5">{f.sanitized_evidence}</div>
                    <div className="text-xs text-emerald-800 mt-0.5">{f.remediation}</div>
                  </div>
                  <SevPill severity={f.severity} />
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ==================== MALWARE & FILE INTEGRITY (FIM) ==================== */
const SAMPLE_WEBSHELL = `<?php
// Suspicious uploaded file sample for YARA-style Malware & SHA-256 FIM check
$payload = $_POST['cmd'];
eval(base64_decode("cGhwaW5mbygpOw=="));
`;

export function MalwareFimView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [subTab, setSubTab] = useState<"analyzer" | "ssh_hunt" | "fim_vault" | "yara_rules">("analyzer");

  const [filename, setFilename] = useState("wp-content/uploads/cache-loader.php");
  const [expectedHash, setExpectedHash] = useState("");
  const [content, setContent] = useState(SAMPLE_WEBSHELL);
  const [result, setResult] = useState<any | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  const [sshTarget, setSshTarget] = useState("");
  const [sshPassword, setSshPassword] = useState("");
  const [sshDirs, setSshDirs] = useState("/var/www/html, /var/www");
  const [sshHuntRes, setSshHuntRes] = useState<any | null>(null);

  const [basePath, setBasePath] = useState("");
  const [baseHash, setBaseHash] = useState("");
  const [verifyInput, setVerifyInput] = useState<Record<string, string>>({});
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);

  const [rCode, setRCode] = useState("");
  const [rCat, setRCat] = useState("Webshell");
  const [rTitle, setRTitle] = useState("");
  const [rSev, setRSev] = useState("critical");
  const [rPattern, setRPattern] = useState("");

  const { data: baselines = [] } = useQuery({
    queryKey: ["fim-baselines", activeOrgId],
    queryFn: () => api.listFimBaselines(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const { data: malwareRules = [] } = useQuery({
    queryKey: ["malware-rules", activeOrgId],
    queryFn: () => api.listMalwareRules(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const scanMut = useMutation({
    mutationFn: () =>
      api.runMalwareFimScan(
        activeOrgId!,
        { filename, content, expected_sha256: expectedHash.trim() || undefined },
        token!,
      ),
    onSuccess: (res) => {
      setResult(res);
      setSavedNotice(null);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["events", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const sshHuntMut = useMutation({
    mutationFn: () =>
      api.runSshMalwareHunt(
        activeOrgId!,
        {
          ssh_target: sshTarget,
          auth_method: "password",
          password: sshPassword,
          authorized_directories: sshDirs.split(",").map((d) => d.trim()).filter(Boolean),
        },
        token!,
      ),
    onSuccess: (res) => {
      setSshHuntRes(res);
      setSshPassword("");
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["events", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  const saveBaselineMut = useMutation({
    mutationFn: ({ filepath, sha256 }: { filepath: string; sha256: string }) =>
      api.createFimBaseline(activeOrgId!, { filepath, sha256 }, token!),
    onSuccess: (created) => {
      setBasePath("");
      setBaseHash("");
      setSavedNotice(`Saved SHA-256 baseline for ${created.filepath} to FIM Vault.`);
      qc.invalidateQueries({ queryKey: ["fim-baselines", activeOrgId] });
    },
  });

  const verifyBaselineMut = useMutation({
    mutationFn: ({ id, val }: { id: string; val: string }) =>
      api.verifyFimBaseline(
        activeOrgId!,
        id,
        val.length === 64 && /^[a-f0-9]+$/i.test(val.trim())
          ? { current_sha256: val.trim() }
          : { current_content: val },
        token!,
      ),
    onSuccess: (res) => {
      setVerifyMsg(
        res.matched
          ? `VERIFIED CLEAN: ${res.baseline.filepath} matches baseline SHA-256.`
          : `TAMPERING DETECTED on ${res.baseline.filepath}! Observed ${res.observed_sha256.slice(0, 16)}... (SecurityEvent logged).`,
      );
      qc.invalidateQueries({ queryKey: ["fim-baselines", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["events", activeOrgId] });
    },
  });

  const addRuleMut = useMutation({
    mutationFn: () =>
      api.createMalwareRule(
        activeOrgId!,
        {
          rule_code: rCode,
          category: rCat,
          title: rTitle,
          severity: rSev,
          pattern: rPattern,
          remediation: "Quarantine file immediately and rotate credentials.",
        },
        token!,
      ),
    onSuccess: () => {
      setRCode("");
      setRTitle("");
      setRPattern("");
      qc.invalidateQueries({ queryKey: ["malware-rules", activeOrgId] });
    },
  });

  function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    file.text().then(setContent);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-2 border-b border-slate-200 pb-2">
        {[
          { key: "analyzer", label: "Malware & IOC File Analyzer" },
          { key: "ssh_hunt", label: "Live SSH Malware & FIM Hunt" },
          { key: "fim_vault", label: `FIM Baseline Vault (${baselines.length})` },
          { key: "yara_rules", label: `YARA-Style Rules (${malwareRules.length})` },
        ].map((t) => (
          <button
            key={t.key}
            type="button"
            onClick={() => setSubTab(t.key as any)}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold ${
              subTab === t.key
                ? "bg-[#0f2136] text-white"
                : "bg-white border border-slate-200 text-slate-600 hover:bg-slate-50"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {savedNotice && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">
          {savedNotice}
        </div>
      )}

      {subTab === "analyzer" && (
        <>
          <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">File Path</label>
                <input
                  value={filename}
                  onChange={(e) => setFilename(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">
                  Expected SHA-256 (optional FIM check)
                </label>
                <input
                  value={expectedHash}
                  onChange={(e) => setExpectedHash(e.target.value)}
                  placeholder="Leave blank to compute IOC hashes"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
                />
              </div>
              <div className="flex gap-2">
                <label className="cursor-pointer px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1.5">
                  <Upload className="w-3.5 h-3.5" /> Upload File
                  <input type="file" onChange={handleFileUpload} className="hidden" />
                </label>
                <button
                  onClick={() => scanMut.mutate()}
                  disabled={scanMut.isPending}
                  className="flex-1 px-4 py-2 rounded-lg bg-[#0f2136] hover:bg-[#1a3552] text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5"
                >
                  <Bug className="w-4 h-4 text-teal-300" />
                  {scanMut.isPending ? "Scanning..." : "Analyze File"}
                </button>
              </div>
            </div>
            <textarea
              rows={7}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              className="w-full font-mono text-xs bg-slate-950 text-amber-200 p-4 rounded-lg border border-slate-700"
            />
          </div>

          {scanMut.isError && (
            <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
              {(scanMut.error as Error)?.message || "Malware/FIM scan failed"}
            </div>
          )}

          {result && (
            <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1 text-xs font-mono text-slate-700">
                  <div><strong>SHA-256:</strong> {result.computed_sha256}</div>
                  {result.ioc_hashes?.sha1 && (
                    <div className="text-slate-500">
                      <strong>SHA-1:</strong> {result.ioc_hashes.sha1} • <strong>MD5:</strong> {result.ioc_hashes.md5}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`px-3 py-1 rounded-full text-xs font-bold ${
                      result.risk_score >= 50
                        ? "bg-red-100 text-red-800"
                        : result.risk_score > 0
                          ? "bg-amber-100 text-amber-800"
                          : "bg-emerald-100 text-emerald-800"
                    }`}
                  >
                    Malware Risk: {result.risk_score ?? 0}/100
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      saveBaselineMut.mutate({ filepath: result.filename, sha256: result.computed_sha256 })
                    }
                    className="px-3 py-1 rounded-lg bg-[#1d9a82] text-white text-xs font-semibold hover:bg-[#17826d]"
                  >
                    + Save to FIM Vault
                  </button>
                </div>
              </div>

              {result.findings.length === 0 ? (
                <div className="text-xs text-emerald-700 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" /> No malware, webshell, or obfuscation signatures matched.
                </div>
              ) : (
                <div className="space-y-2">
                  {result.findings.map((f: any) => (
                    <div key={f.id} className="p-3.5 rounded-lg border border-red-200 bg-red-50/50 space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-sm text-red-900 flex items-center gap-1.5">
                          <ShieldAlert className="w-4 h-4" /> {f.title}
                        </span>
                        <SevPill severity={f.severity} />
                      </div>
                      <div className="text-xs font-mono text-slate-700">{f.sanitized_evidence}</div>
                      <div className="text-xs text-emerald-800">{f.remediation}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </>
      )}

      {subTab === "ssh_hunt" && (
        <div className="space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sshHuntMut.mutate();
            }}
            className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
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
                value={sshPassword}
                onChange={(e) => setSshPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Directories to Hunt</label>
              <input
                value={sshDirs}
                onChange={(e) => setSshDirs(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
              />
            </div>
            <button
              type="submit"
              disabled={sshHuntMut.isPending}
              className="px-4 py-2 rounded-lg bg-red-700 hover:bg-red-800 text-white text-sm font-semibold inline-flex items-center justify-center gap-1.5"
            >
              <Terminal className="w-4 h-4" />
              {sshHuntMut.isPending ? "Hunting..." : "Run SSH Malware Hunt"}
            </button>
          </form>

          {sshHuntRes && !sshHuntRes.connected && (
            <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
              {sshHuntRes.error}
            </div>
          )}

          {sshHuntRes && sshHuntRes.connected && (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="bg-white p-4 rounded-xl border border-slate-200">
                  <div className="text-slate-500">PHP in uploads/</div>
                  <div className="text-2xl font-bold text-red-700 mt-1">{sshHuntRes.php_in_uploads?.length ?? 0}</div>
                </div>
                <div className="bg-white p-4 rounded-xl border border-slate-200">
                  <div className="text-slate-500">Webshell Hits</div>
                  <div className="text-2xl font-bold text-red-700 mt-1">{sshHuntRes.webshell_hits?.length ?? 0}</div>
                </div>
                <div className="bg-white p-4 rounded-xl border border-slate-200">
                  <div className="text-slate-500">World-Writable Dirs (777)</div>
                  <div className="text-2xl font-bold text-amber-700 mt-1">{sshHuntRes.world_writable_dirs?.length ?? 0}</div>
                </div>
                <div className="bg-white p-4 rounded-xl border border-slate-200">
                  <div className="text-slate-500">Modified PHP (7d)</div>
                  <div className="text-2xl font-bold text-[#0f2136] mt-1">{sshHuntRes.recently_modified_php?.length ?? 0}</div>
                </div>
              </div>

              {sshHuntRes.fim_snapshots?.length > 0 && (
                <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
                  <div className="font-semibold text-sm text-[#0f2136]">
                    Live Core File SHA-256 Snapshots (Save to FIM Baseline Vault)
                  </div>
                  {sshHuntRes.fim_snapshots.map((snap: any) => (
                    <div key={snap.filepath} className="flex flex-wrap items-center justify-between gap-2 py-1.5 border-b border-slate-100 font-mono">
                      <div>
                        <div className="font-semibold text-[#0f2136]">{snap.filepath}</div>
                        <div className="text-[11px] text-slate-500">{snap.sha256}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => saveBaselineMut.mutate({ filepath: snap.filepath, sha256: snap.sha256 })}
                        className="px-2.5 py-1 rounded bg-[#1d9a82] text-white text-[11px] font-sans font-semibold hover:bg-[#17826d]"
                      >
                        + Pin Baseline
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {sshHuntRes.recently_modified_php?.length > 0 && (
                <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
                  <div className="font-semibold text-sm text-[#0f2136]">Recently Modified PHP Files (Last 7 Days)</div>
                  <pre className="bg-slate-950 text-amber-200 p-3 rounded-lg font-mono text-[11px] max-h-48 overflow-auto">
                    {sshHuntRes.recently_modified_php.join("\n")}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {subTab === "fim_vault" && (
        <div className="space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              saveBaselineMut.mutate({ filepath: basePath, sha256: baseHash });
            }}
            className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-3 gap-3 items-end"
          >
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">File Path</label>
              <input
                required
                value={basePath}
                onChange={(e) => setBasePath(e.target.value)}
                placeholder="/var/www/html/wp-config.php"
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Known-Good SHA-256 Hash</label>
              <input
                required
                value={baseHash}
                onChange={(e) => setBaseHash(e.target.value)}
                placeholder="64-char hex SHA-256"
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
              />
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-sm font-semibold hover:bg-[#1a3552]"
            >
              Add FIM Baseline
            </button>
          </form>

          {verifyMsg && (
            <div className="p-3 rounded-lg bg-blue-50 border border-blue-200 text-xs text-blue-900 font-medium">
              {verifyMsg}
            </div>
          )}

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            {baselines.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">
                No FIM baselines pinned yet. Pin core files from the Analyzer or SSH Malware Hunt tabs, or add one above.
              </div>
            ) : (
              <div className="divide-y divide-slate-100">
                {baselines.map((b: any) => (
                  <div key={b.id} className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs">
                    <div>
                      <div className="font-mono font-semibold text-[#0f2136]">{b.filepath}</div>
                      <div className="font-mono text-[11px] text-slate-500">{b.sha256}</div>
                      <span
                        className={`inline-block mt-1 px-2 py-0.5 rounded-full text-[11px] font-semibold uppercase ${
                          b.status === "tampered" ? "bg-red-100 text-red-800" : "bg-emerald-100 text-emerald-800"
                        }`}
                      >
                        {b.status}
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <input
                        value={verifyInput[b.id] || ""}
                        onChange={(e) => setVerifyInput({ ...verifyInput, [b.id]: e.target.value })}
                        placeholder="Paste current SHA-256 or file content"
                        className="px-2.5 py-1.5 border border-slate-300 rounded-lg font-mono text-xs w-64"
                      />
                      <button
                        type="button"
                        onClick={() => verifyBaselineMut.mutate({ id: b.id, val: verifyInput[b.id] || "" })}
                        className="px-3 py-1.5 rounded-lg bg-[#1d9a82] text-white font-semibold hover:bg-[#17826d]"
                      >
                        Verify
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          api.deleteFimBaseline(activeOrgId!, b.id, token!).then(() =>
                            qc.invalidateQueries({ queryKey: ["fim-baselines", activeOrgId] }),
                          )
                        }
                        className="px-2 py-1.5 rounded-lg border border-red-200 text-red-700 hover:bg-red-50"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {subTab === "yara_rules" && (
        <div className="space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              addRuleMut.mutate();
            }}
            className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
          >
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Rule Code</label>
              <input
                required
                value={rCode}
                onChange={(e) => setRCode(e.target.value)}
                placeholder="CUSTOM-SHELL-01"
                className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Title</label>
              <input
                required
                value={rTitle}
                onChange={(e) => setRTitle(e.target.value)}
                placeholder="Custom Backdoor Pattern"
                className="w-full px-3 py-2 text-xs border border-slate-300 rounded-lg"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Regex / YARA Pattern</label>
              <input
                required
                value={rPattern}
                onChange={(e) => setRPattern(e.target.value)}
                placeholder="backdoor_exec\("
                className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Category &amp; Severity</label>
              <div className="flex gap-1.5">
                <input
                  value={rCat}
                  onChange={(e) => setRCat(e.target.value)}
                  className="w-1/2 px-2 py-2 text-xs border border-slate-300 rounded-lg"
                />
                <select
                  value={rSev}
                  onChange={(e) => setRSev(e.target.value)}
                  className="w-1/2 px-2 py-2 text-xs border border-slate-300 rounded-lg bg-white"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                </select>
              </div>
            </div>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-xs font-semibold hover:bg-[#1a3552]"
            >
              + Add Custom Rule
            </button>
          </form>

          <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 uppercase">
                <tr>
                  <th className="px-4 py-2.5">Rule ID</th>
                  <th className="px-4 py-2.5">Category</th>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Title &amp; Pattern</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {malwareRules.map((r: any) => (
                  <tr key={r.rule_code}>
                    <td className="px-4 py-2.5 font-mono font-semibold text-[#0f2136]">{r.rule_code}</td>
                    <td className="px-4 py-2.5 text-slate-600">{r.category}</td>
                    <td className="px-4 py-2.5"><SevPill severity={r.severity} /></td>
                    <td className="px-4 py-2.5">
                      <div className="font-semibold text-[#0f2136]">{r.title}</div>
                      <div className="font-mono text-[11px] text-slate-500 truncate max-w-lg">{r.pattern}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

/* ==================== PASSIVE API SECURITY TESTER ==================== */
export function ApiSecurityView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [endpointUrl, setEndpointUrl] = useState("https://api.github.com");
  const [result, setResult] = useState<any | null>(null);

  const scanMut = useMutation({
    mutationFn: () => api.runApiAudit(activeOrgId!, endpointUrl, token!),
    onSuccess: (res) => {
      setResult(res);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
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
            Authorized Public API Endpoint URL (Checks CORS reflection, Cache-Control &amp; error leaks)
          </label>
          <input
            required
            value={endpointUrl}
            onChange={(e) => setEndpointUrl(e.target.value)}
            placeholder="https://api.example.com/v1/health"
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          disabled={scanMut.isPending}
          className="px-5 py-2 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2 shrink-0"
        >
          <Webhook className="w-4 h-4" />
          {scanMut.isPending ? "Testing..." : "Run Passive API Audit"}
        </button>
      </form>

      {scanMut.isError && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
          {(scanMut.error as Error)?.message || "Scan failed"}
        </div>
      )}

      {result && (
        <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3 text-xs">
          {result.error ? (
            <div className="text-red-700">{result.error}</div>
          ) : (
            <>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-500">HTTP Status</div>
                  <div className="font-bold text-base text-[#0f2136]">{result.status_code}</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-500">CORS Allow-Origin</div>
                  <div className="font-mono font-semibold text-[#0f2136]">{result.cors_origin || "Not exposed"}</div>
                </div>
                <div className="p-3 rounded-lg bg-slate-50 border border-slate-200">
                  <div className="text-slate-500">Cache-Control</div>
                  <div className="font-mono text-[#0f2136] truncate">{result.cache_control || "Missing"}</div>
                </div>
              </div>
              <div className="space-y-2 pt-2">
                <h3 className="text-sm font-semibold text-[#0f2136]">API Findings ({result.findings.length})</h3>
                {result.findings.length === 0 ? (
                  <div className="text-emerald-700">No passive API misconfigurations detected.</div>
                ) : (
                  result.findings.map((f: any) => (
                    <div key={f.id} className="p-3 rounded-lg border border-slate-200 flex justify-between gap-3">
                      <div>
                        <div className="font-semibold text-sm text-[#0f2136]">{f.title}</div>
                        <div className="text-slate-600">{f.sanitized_evidence}</div>
                        <div className="text-emerald-800 mt-0.5">{f.remediation}</div>
                      </div>
                      <SevPill severity={f.severity} />
                    </div>
                  ))
                )}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

/* ==================== SCAN SCHEDULER ==================== */
export function SchedulerView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [profile, setProfile] = useState("passive_web");
  const [cron, setCron] = useState("0 2 * * *");

  const { data: schedules = [] } = useQuery({
    queryKey: ["schedules", activeOrgId],
    queryFn: () => api.listSchedules(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const createMut = useMutation({
    mutationFn: () => api.createSchedule(activeOrgId!, { profile, schedule_cron: cron }, token!),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["schedules", activeOrgId] }),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: "active" | "paused" }) =>
      api.toggleSchedule(activeOrgId!, id, status, token!),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["schedules", activeOrgId] }),
  });

  const delMut = useMutation({
    mutationFn: (id: string) => api.deleteSchedule(activeOrgId!, id, token!),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["schedules", activeOrgId] }),
  });

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          createMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-3 gap-3 items-end"
      >
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Scanner Profile</label>
          <select
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
          >
            <option value="passive_web">Passive Web &amp; Headers</option>
            <option value="ssl_dns_audit">SSL/TLS &amp; DNS Security</option>
            <option value="cms_dependency_sca">CMS &amp; Dependency Inventory</option>
            <option value="database_metadata_audit">Database Metadata Audit</option>
            <option value="ssh_hardening">SSH Server Hardening</option>
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Cron Schedule</label>
          <select
            value={cron}
            onChange={(e) => setCron(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white font-mono"
          >
            <option value="0 2 * * *">0 2 * * * (Daily at 02:00)</option>
            <option value="0 */6 * * *">0 */6 * * * (Every 6 hours)</option>
            <option value="0 3 * * 1">0 3 * * 1 (Weekly Monday 03:00)</option>
            <option value="0 0 1 * *">0 0 1 * * (Monthly 1st at 00:00)</option>
          </select>
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-sm font-semibold inline-flex items-center justify-center gap-1.5 hover:bg-[#1a3552]"
        >
          <Plus className="w-4 h-4" /> Create Recurring Schedule
        </button>
      </form>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center gap-2">
          <CalendarClock className="w-4 h-4 text-[#1d9a82]" />
          <h3 className="text-sm font-semibold text-[#0f2136]">Active &amp; Paused Schedules ({schedules.length})</h3>
        </div>
        {schedules.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No recurring schedules yet. Add one above to automate continuous non-destructive monitoring.
          </div>
        ) : (
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
              <tr>
                <th className="px-5 py-3">Profile</th>
                <th className="px-5 py-3">Cron</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3 text-right">Controls</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {schedules.map((s) => (
                <tr key={s.id}>
                  <td className="px-5 py-3 font-semibold text-[#0f2136]">{s.profile}</td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-600">{s.schedule_cron}</td>
                  <td className="px-5 py-3">
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-xs font-medium capitalize ${
                        s.status === "active"
                          ? "bg-emerald-50 text-emerald-700 border border-emerald-200"
                          : "bg-slate-100 text-slate-600 border border-slate-200"
                      }`}
                    >
                      {s.status}
                    </span>
                  </td>
                  <td className="px-5 py-3 text-right space-x-2">
                    <button
                      onClick={() =>
                        toggleMut.mutate({ id: s.id, status: s.status === "active" ? "paused" : "active" })
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-300 text-xs font-medium hover:bg-slate-50"
                    >
                      {s.status === "active" ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                      {s.status === "active" ? "Pause" : "Resume"}
                    </button>
                    <button
                      onClick={() => delMut.mutate(s.id)}
                      className="inline-flex items-center px-2 py-1 rounded-lg border border-red-200 text-red-700 text-xs hover:bg-red-50"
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
    </div>
  );
}

/* ==================== SECURITY RULES CATALOG & PRIORITY CALCULATOR ==================== */
export function RulesCalculatorView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();

  // Interactive Blueprint Priority Formula: P = 0.5V + 0.2E + 0.2A + 0.1C
  const [v, setV] = useState(9);
  const [e, setE] = useState(8);
  const [a, setA] = useState(9);
  const [c, setC] = useState(8);
  const pScore = Math.round((0.5 * v + 0.2 * e + 0.2 * a + 0.1 * c) * 100) / 100;
  const tier = pScore >= 9 ? "critical" : pScore >= 7 ? "high" : pScore >= 4 ? "medium" : "low";

  const [ruleCode, setRuleCode] = useState("");
  const [category, setCategory] = useState("Injection");
  const [cweId, setCweId] = useState("CWE-89");
  const [severity, setSeverity] = useState("high");
  const [guidance, setGuidance] = useState("");

  const { data: rules = [] } = useQuery({
    queryKey: ["rules", activeOrgId],
    queryFn: () => api.listRules(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const addRuleMut = useMutation({
    mutationFn: () =>
      api.createRule(
        activeOrgId!,
        {
          rule_code: ruleCode,
          engine: "custom",
          category,
          cwe_id: cweId,
          asvs_control: "ASVS Custom",
          default_severity: severity,
          remediation_guidance: guidance,
        },
        token!,
      ),
    onSuccess: () => {
      setRuleCode("");
      setGuidance("");
      qc.invalidateQueries({ queryKey: ["rules", activeOrgId] });
    },
  });

  return (
    <div className="space-y-6">
      {/* Live Priority Heuristic Calculator */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-[#0f2136] flex items-center gap-2">
              <Sliders className="w-4 h-4 text-[#1d9a82]" /> Risk Priority Calculator (Blueprint Heuristic)
            </h3>
            <p className="text-xs text-slate-500 font-mono mt-0.5">
              P = 0.5V + 0.2E + 0.2A + 0.1C (stored separately from CVSS 4.0)
            </p>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-2xl font-bold text-[#0f2136] font-mono">{pScore.toFixed(1)} / 10</span>
            <SevPill severity={tier} />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
          {[
            { label: "V — Vulnerability Severity", val: v, set: setV },
            { label: "E — Asset Exposure", val: e, set: setE },
            { label: "A — Business Criticality", val: a, set: setA },
            { label: "C — Detection Confidence", val: c, set: setC },
          ].map((item) => (
            <div key={item.label} className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5">
              <div className="flex justify-between font-medium text-slate-700">
                <span>{item.label}</span>
                <span className="font-mono font-bold">{item.val}</span>
              </div>
              <input
                type="range"
                min={0}
                max={10}
                step={0.5}
                value={item.val}
                onChange={(ev) => item.set(Number(ev.target.value))}
                className="w-full accent-[#1d9a82]"
              />
            </div>
          ))}
        </div>
      </div>

      {/* Add Custom Security Rule */}
      <form
        onSubmit={(ev) => {
          ev.preventDefault();
          addRuleMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
      >
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Rule Code</label>
          <input
            required
            placeholder="CUSTOM-SSRF-01"
            value={ruleCode}
            onChange={(ev) => setRuleCode(ev.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Category</label>
          <input
            required
            value={category}
            onChange={(ev) => setCategory(ev.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">CWE / Severity</label>
          <div className="flex gap-1.5">
            <input
              value={cweId}
              onChange={(ev) => setCweId(ev.target.value)}
              className="w-1/2 px-2 py-2 text-xs border border-slate-300 rounded-lg font-mono"
            />
            <select
              value={severity}
              onChange={(ev) => setSeverity(ev.target.value)}
              className="w-1/2 px-2 py-2 text-xs border border-slate-300 rounded-lg bg-white"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Remediation Guidance</label>
          <input
            required
            placeholder="Validate URL against allowlist..."
            value={guidance}
            onChange={(ev) => setGuidance(ev.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-sm font-semibold hover:bg-[#1a3552]"
        >
          Add Rule
        </button>
      </form>

      {/* OWASP ASVS / CWE Detection Rules Catalog */}
      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-[#0f2136]">
            OWASP ASVS / CWE Detection Rules Catalog ({rules.length})
          </h3>
        </div>
        <table className="w-full text-sm text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
            <tr>
              <th className="px-5 py-3">Rule ID</th>
              <th className="px-5 py-3">CWE / ASVS</th>
              <th className="px-5 py-3">Severity</th>
              <th className="px-5 py-3">Remediation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rules.map((r) => (
              <tr key={r.id}>
                <td className="px-5 py-3 font-mono text-xs font-semibold text-[#0f2136]">{r.rule_code}</td>
                <td className="px-5 py-3 text-xs text-slate-600">
                  {r.cwe_id || "—"} • {r.asvs_control || "—"}
                </td>
                <td className="px-5 py-3">
                  <SevPill severity={r.default_severity} />
                </td>
                <td className="px-5 py-3 text-xs text-slate-600">{r.remediation_guidance}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
