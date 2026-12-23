import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  Copy,
  FileWarning,
  Flame,
  KeySquare,
  Lock,
  Play,
  Shield,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

/* ==================== 1. WAF, FIREWALL & HARDENING RULE GENERATOR ==================== */
export function WafFirewallView() {
  const { token, activeOrgId } = useAuthStore();
  const [stack, setStack] = useState("nginx");
  const [domain, setDomain] = useState("nubicus.com");
  const [blockIps, setBlockIps] = useState("");
  const [wpMode, setWpMode] = useState(true);
  const [output, setOutput] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const mut = useMutation({
    mutationFn: () =>
      api.generateWafRules(
        activeOrgId!,
        {
          target_stack: stack,
          domain,
          block_ips: blockIps.split(",").map((s) => s.trim()).filter(Boolean),
          wordpress_mode: wpMode,
        },
        token!,
      ),
    onSuccess: (res) => {
      setOutput(res.config);
      setCopied(false);
    },
  });

  function copyOutput() {
    if (!output) return;
    navigator.clipboard?.writeText(output);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-xl border border-slate-200 p-6 space-y-4">
        <div>
          <h3 className="text-base font-semibold text-[#0f2136] flex items-center gap-2">
            <Shield className="w-4 h-4 text-[#1d9a82]" /> WAF, Firewall &amp; Hardening Rule Generator
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Generate production-ready security headers, .env/.git/xmlrpc blocks, UFW rules, Fail2ban jails, and strict CSP policies.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Target Stack</label>
            <select
              value={stack}
              onChange={(e) => setStack(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="nginx">Nginx Security Block</option>
              <option value="apache">Apache .htaccess Hardening</option>
              <option value="ufw">Linux UFW Firewall Script</option>
              <option value="fail2ban">Fail2ban SSH &amp; Web Jail</option>
              <option value="csp">Strict Content-Security-Policy</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">Domain</label>
            <input
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Abusive IPs to Block (comma-separated)
            </label>
            <input
              value={blockIps}
              onChange={(e) => setBlockIps(e.target.value)}
              placeholder="203.0.113.5, 198.51.100.22"
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-slate-700">
            <input type="checkbox" checked={wpMode} onChange={(e) => setWpMode(e.target.checked)} />
            Include WordPress protections (block PHP in /uploads/ &amp; /xmlrpc.php)
          </label>
          <button
            type="button"
            onClick={() => mut.mutate()}
            className="px-5 py-2 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2"
          >
            <Play className="w-4 h-4" /> Generate Hardened Config
          </button>
        </div>
      </div>

      {output && (
        <div className="bg-slate-950 text-emerald-200 rounded-xl border border-slate-800 p-5 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="text-teal-300 font-semibold uppercase tracking-wider">
              Generated {stack.toUpperCase()} Security Configuration
            </span>
            <button
              type="button"
              onClick={copyOutput}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-white/10 hover:bg-white/20 text-white text-xs"
            >
              {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <pre className="text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap">{output}</pre>
        </div>
      )}
    </div>
  );
}

/* ==================== 2. THREAT INTEL & LOG ANOMALY ANALYZER ==================== */
const SAMPLE_LOG = `203.0.113.45 - - [23/Dec/2026:10:01:02 +0000] "GET /index.php?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1" 200 1234 "-" "sqlmap/1.8"
203.0.113.45 - - [23/Dec/2026:10:01:04 +0000] "GET /../../etc/passwd HTTP/1.1" 403 162 "-" "sqlmap/1.8"
198.51.100.77 - - [23/Dec/2026:10:02:10 +0000] "POST /wp-login.php HTTP/1.1" 401 412 "-" "Mozilla/5.0"
198.51.100.77 - - [23/Dec/2026:10:02:11 +0000] "POST /wp-login.php HTTP/1.1" 401 412 "-" "Mozilla/5.0"
198.51.100.77 - - [23/Dec/2026:10:02:12 +0000] "POST /wp-login.php HTTP/1.1" 401 412 "-" "Mozilla/5.0"
198.51.100.77 - - [23/Dec/2026:10:02:13 +0000] "POST /wp-login.php HTTP/1.1" 401 412 "-" "Mozilla/5.0"
198.51.100.77 - - [23/Dec/2026:10:02:14 +0000] "POST /wp-login.php HTTP/1.1" 401 412 "-" "Mozilla/5.0"`;

export function ThreatIntelLogsView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [sourceName, setSourceName] = useState("nginx_access.log");
  const [logContent, setLogContent] = useState(SAMPLE_LOG);
  const [res, setRes] = useState<any | null>(null);

  const mut = useMutation({
    mutationFn: () => api.runLogAnalysis(activeOrgId!, { source_name: sourceName, log_content: logContent }, token!),
    onSuccess: (data) => {
      setRes(data);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["events", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setSourceName(file.name);
    file.text().then(setLogContent);
  }

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex items-end gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Log Source</label>
              <input
                value={sourceName}
                onChange={(e) => setSourceName(e.target.value)}
                className="px-3 py-2 text-sm border border-slate-300 rounded-lg font-mono"
              />
            </div>
            <label className="cursor-pointer px-3 py-2 rounded-lg border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5" /> Upload Log File
              <input type="file" accept=".log,.txt" onChange={handleUpload} className="hidden" />
            </label>
          </div>
          <button
            type="button"
            disabled={mut.isPending}
            onClick={() => mut.mutate()}
            className="px-5 py-2 rounded-lg bg-[#0f2136] hover:bg-[#1a3552] text-white text-sm font-semibold inline-flex items-center gap-2"
          >
            <FileWarning className="w-4 h-4 text-teal-300" />
            {mut.isPending ? "Analyzing..." : "Analyze Logs for Attacks & Anomalies"}
          </button>
        </div>

        <textarea
          rows={8}
          value={logContent}
          onChange={(e) => setLogContent(e.target.value)}
          className="w-full font-mono text-xs bg-slate-950 text-emerald-200 p-4 rounded-lg border border-slate-700"
        />
      </div>

      {res && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
            <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
              <h3 className="text-sm font-semibold text-[#0f2136]">
                Top Source IPs ({res.total_lines} lines analyzed)
              </h3>
              {res.top_source_ips.map((row: any) => (
                <div key={row.ip} className="flex justify-between font-mono py-1 border-b border-slate-100">
                  <span>{row.ip}</span>
                  <span>
                    {row.requests} req •{" "}
                    <strong className={row.suspicious >= 5 ? "text-red-700" : "text-slate-600"}>
                      {row.suspicious} suspicious
                    </strong>
                  </span>
                </div>
              ))}
            </div>

            <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2">
              <h3 className="text-sm font-semibold text-[#0f2136]">Recommended Firewall Block Commands</h3>
              {res.recommended_blocks?.length > 0 ? (
                <pre className="bg-slate-950 text-amber-200 p-3 rounded-lg font-mono text-[11px] overflow-x-auto">
                  {res.recommended_blocks.join("\n")}
                </pre>
              ) : (
                <p className="text-slate-500">No IPs crossed the brute-force threshold (&gt;= 5 suspicious hits).</p>
              )}
            </div>
          </div>

          {res.findings?.length > 0 && (
            <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2 text-xs">
              <h3 className="text-sm font-semibold text-[#0f2136]">
                Threat Indicators Persisted ({res.findings.length})
              </h3>
              {res.findings.map((f: any) => (
                <div key={f.id} className="p-3 rounded-lg bg-red-50/50 border border-red-200 space-y-1">
                  <div className="font-semibold text-red-900 flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4" /> {f.title}
                  </div>
                  <div className="font-mono text-slate-700">{f.sanitized_evidence}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ==================== 3. CRYPTO & AUTH SECURITY LAB (JWT + PASSWORD ENTROPY) ==================== */
export function CryptoAuthLabView() {
  const { token, activeOrgId } = useAuthStore();
  const [jwtInput, setJwtInput] = useState("");
  const [jwtRes, setJwtRes] = useState<any | null>(null);
  const [pwInput, setPwInput] = useState("");
  const [pwRes, setPwRes] = useState<any | null>(null);

  const jwtMut = useMutation({
    mutationFn: () => api.inspectJwt(activeOrgId!, jwtInput, token!),
    onSuccess: setJwtRes,
  });

  const pwMut = useMutation({
    mutationFn: () => api.auditPassword(activeOrgId!, pwInput, token!),
    onSuccess: setPwRes,
  });

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* JWT Security Inspector */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 space-y-4">
        <div>
          <h3 className="text-base font-semibold text-[#0f2136] flex items-center gap-2">
            <KeySquare className="w-4 h-4 text-[#1d9a82]" /> JWT Security Inspector
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Decodes header &amp; claims locally and flags alg:none, missing exp, expired tokens, and PII/secret leaks.
          </p>
        </div>
        <textarea
          rows={4}
          value={jwtInput}
          onChange={(e) => setJwtInput(e.target.value)}
          placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
          className="w-full font-mono text-xs p-3 border border-slate-300 rounded-lg"
        />
        <button
          type="button"
          disabled={!jwtInput.trim() || jwtMut.isPending}
          onClick={() => jwtMut.mutate()}
          className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-xs font-semibold hover:bg-[#1a3552] disabled:opacity-50"
        >
          Inspect JWT Security
        </button>
        {jwtRes && (
          <div className="space-y-2 text-xs">
            {jwtRes.issues?.length > 0 ? (
              jwtRes.issues.map((iss: any, idx: number) => (
                <div key={idx} className="p-2.5 rounded-lg bg-amber-50 border border-amber-200 text-amber-900">
                  <strong>{typeof iss === "string" ? iss : `[${iss.severity?.toUpperCase()} ${iss.cwe}] ${iss.detail}`}</strong>
                </div>
              ))
            ) : (
              <div className="p-2.5 rounded-lg bg-emerald-50 border border-emerald-200 text-emerald-800">
                No structural JWT issues detected.
              </div>
            )}
            {jwtRes.claims && (
              <pre className="bg-slate-950 text-sky-200 p-3 rounded-lg font-mono text-[11px] overflow-x-auto">
                {JSON.stringify({ header: jwtRes.header, claims: jwtRes.claims }, null, 2)}
              </pre>
            )}
          </div>
        )}
      </div>

      {/* Password Entropy & Argon2id Policy Auditor */}
      <div className="bg-white rounded-xl border border-slate-200 p-6 space-y-4">
        <div>
          <h3 className="text-base font-semibold text-[#0f2136] flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#1d9a82]" /> Password Strength &amp; Entropy Auditor
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Measures Shannon entropy, character-pool bits, and Argon2id hashing compliance (never stored).
          </p>
        </div>
        <input
          type="password"
          value={pwInput}
          onChange={(e) => setPwInput(e.target.value)}
          placeholder="Enter candidate password to evaluate"
          className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
        />
        <button
          type="button"
          disabled={!pwInput || pwMut.isPending}
          onClick={() => pwMut.mutate()}
          className="px-4 py-2 rounded-lg bg-[#1d9a82] text-white text-xs font-semibold hover:bg-[#17826d] disabled:opacity-50"
        >
          Audit Password Entropy
        </button>
        {pwRes && (
          <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 space-y-2 text-xs">
            <div className="flex justify-between font-semibold text-sm">
              <span>Rating: {pwRes.rating}</span>
              <span className="font-mono text-[#1d9a82]">{pwRes.pool_entropy_bits} bits</span>
            </div>
            <div>Length: {pwRes.length} • Shannon bits: {pwRes.shannon_entropy_bits}</div>
            <div className="font-mono text-[11px] text-slate-600">Hash: {pwRes.recommended_hash}</div>
            {pwRes.recommendations?.length > 0 && (
              <ul className="list-disc pl-4 text-amber-800 space-y-0.5">
                {pwRes.recommendations.map((r: string, i: number) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

/* ==================== 4. INCIDENT RESPONSE & DEFENSIVE PLAYBOOKS ==================== */
export function IncidentResponseView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("high");
  const [playbookId, setPlaybookId] = useState("pb-wp-webshell");

  const { data } = useQuery({
    queryKey: ["incidents", activeOrgId],
    queryFn: () => api.listIncidents(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const createMut = useMutation({
    mutationFn: () => api.createIncident(activeOrgId!, { title, severity, playbook_id: playbookId }, token!),
    onSuccess: () => {
      setTitle("");
      qc.invalidateQueries({ queryKey: ["incidents", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["audit-logs", activeOrgId] });
    },
  });

  const patchMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.updateIncidentStatus(activeOrgId!, id, status, token!),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["incidents", activeOrgId] }),
  });

  const incidents = data?.incidents ?? [];
  const playbooks = data?.playbooks ?? [];

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          createMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
      >
        <div className="md:col-span-2">
          <label className="block text-xs font-medium text-slate-600 mb-1">Incident Title</label>
          <input
            required
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Suspicious PHP webshell detected on production server"
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Playbook &amp; Severity</label>
          <div className="flex gap-1.5">
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="w-1/2 px-2 py-2 text-xs border border-slate-300 rounded-lg bg-white"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
            </select>
            <select
              value={playbookId}
              onChange={(e) => setPlaybookId(e.target.value)}
              className="w-1/2 px-2 py-2 text-xs border border-slate-300 rounded-lg bg-white"
            >
              {playbooks.map((p: any) => (
                <option key={p.id} value={p.id}>{p.title.slice(0, 18)}...</option>
              ))}
            </select>
          </div>
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-red-700 hover:bg-red-800 text-white text-sm font-semibold inline-flex items-center justify-center gap-1.5"
        >
          <Flame className="w-4 h-4" /> Open Incident
        </button>
      </form>

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-[#0f2136]">Active &amp; Closed Incidents ({incidents.length})</h3>
        </div>
        {incidents.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">No security incidents opened.</div>
        ) : (
          <div className="divide-y divide-slate-100">
            {incidents.map((inc: any) => (
              <div key={inc.id} className="p-4 flex items-center justify-between gap-4 text-xs">
                <div>
                  <div className="font-semibold text-sm text-[#0f2136]">{inc.title}</div>
                  <div className="text-slate-500 mt-0.5 uppercase">
                    {inc.severity} • Opened {new Date(inc.created_at).toLocaleString()}
                  </div>
                </div>
                <select
                  value={inc.status}
                  onChange={(e) => patchMut.mutate({ id: inc.id, status: e.target.value })}
                  className="px-3 py-1.5 border border-slate-300 rounded-lg bg-white font-medium"
                >
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="contained">Contained</option>
                  <option value="eradicated">Eradicated</option>
                  <option value="closed">Closed</option>
                </select>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Defensive IR Playbooks */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {playbooks.map((pb: any) => (
          <div key={pb.id} className="bg-white rounded-xl border border-slate-200 p-5 space-y-2.5 text-xs">
            <div className="font-semibold text-sm text-[#0f2136]">{pb.title}</div>
            <ol className="list-decimal pl-4 space-y-1.5 text-slate-600">
              {pb.steps.map((s: string, i: number) => (
                <li key={i}>{s}</li>
              ))}
            </ol>
          </div>
        ))}
      </div>
    </div>
  );
}
