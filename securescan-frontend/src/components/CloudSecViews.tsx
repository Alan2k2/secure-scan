import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Box,
  Check,
  CheckCircle2,
  Copy,
  GitPullRequest,
  MailCheck,
  Play,
  ShieldAlert,
  Upload,
  Wrench,
} from "lucide-react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

/* ==================== 1. DOCKER & CONTAINER SECURITY AUDITOR ==================== */
const SAMPLE_DOCKERFILE = `FROM python:latest
WORKDIR /app
ENV DB_PASSWORD=SuperSecretHardcodedPassword123
RUN curl -sSL https://example.com/install.sh | bash
COPY . .
CMD ["python", "app.py"]
`;

export function DockerCloudView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [filename, setFilename] = useState("Dockerfile");
  const [content, setContent] = useState(SAMPLE_DOCKERFILE);
  const [res, setRes] = useState<any | null>(null);

  const mut = useMutation({
    mutationFn: () => api.runDockerAudit(activeOrgId!, { filename, content }, token!),
    onSuccess: (data) => {
      setRes(data);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    file.text().then(setContent);
  }

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-2xl border border-slate-200/80 p-6 shadow-xs space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex items-end gap-3">
            <div>
              <label className="block text-xs font-semibold text-slate-600 mb-1">Config Filename</label>
              <input
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                className="px-3 py-2 text-sm font-mono border border-slate-300 rounded-xl"
              />
            </div>
            <label className="cursor-pointer px-3.5 py-2 rounded-xl border border-slate-300 text-xs font-semibold text-slate-700 hover:bg-slate-50 inline-flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5" /> Upload Dockerfile / Compose
              <input type="file" onChange={handleUpload} className="hidden" />
            </label>
          </div>
          <button
            type="button"
            disabled={mut.isPending}
            onClick={() => mut.mutate()}
            className="px-5 py-2.5 rounded-xl bg-[#081221] hover:bg-[#132c4d] text-white text-xs font-semibold inline-flex items-center gap-2"
          >
            <Box className="w-4 h-4 text-teal-300" />
            {mut.isPending ? "Auditing Container..." : "Audit Container Security"}
          </button>
        </div>

        <textarea
          rows={9}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          className="w-full font-mono text-xs bg-slate-950 text-sky-200 p-4 rounded-xl border border-slate-800"
        />
      </div>

      {res && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
            {res.checks.map((c: any) => (
              <div
                key={c.name}
                className={`p-4 rounded-xl border text-xs flex items-center justify-between ${
                  c.passed ? "bg-emerald-50/70 border-emerald-200" : "bg-red-50/70 border-red-200"
                }`}
              >
                <span className="font-semibold text-[#081221]">{c.name}</span>
                <span className={`font-bold ${c.passed ? "text-emerald-700" : "text-red-700"}`}>
                  {c.passed ? "PASS" : "ISSUE"}
                </span>
              </div>
            ))}
          </div>

          {res.findings?.length > 0 && (
            <div className="bg-white rounded-2xl border border-slate-200/80 p-5 space-y-2.5 text-xs">
              <h3 className="text-sm font-bold text-[#081221]">Container Findings ({res.findings.length})</h3>
              {res.findings.map((f: any) => (
                <div key={f.id} className="p-3.5 rounded-xl bg-slate-50 border border-slate-200 space-y-1">
                  <div className="flex justify-between font-semibold text-sm text-[#081221]">
                    <span>{f.title} ({f.cwe_id})</span>
                    <span className="uppercase text-xs text-red-700">{f.severity}</span>
                  </div>
                  <div className="text-slate-600">{f.sanitized_evidence}</div>
                  <div className="text-emerald-800"><strong>Fix:</strong> {f.remediation}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* ==================== 2. EMAIL SECURITY & SPOOFING AUDITOR ==================== */
export function EmailSecurityView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [domain, setDomain] = useState("nubicus.com");
  const [res, setRes] = useState<any | null>(null);

  const mut = useMutation({
    mutationFn: () => api.runEmailSecurityAudit(activeOrgId!, domain, token!),
    onSuccess: (data) => {
      setRes(data);
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
    },
  });

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          mut.mutate();
        }}
        className="bg-white rounded-2xl border border-slate-200/80 p-5 shadow-xs flex flex-col sm:flex-row gap-3 items-end"
      >
        <div className="flex-1 w-full">
          <label className="block text-xs font-semibold text-slate-600 mb-1">
            Domain (Deep SPF, DMARC Policy, DKIM Selector Probing, MX &amp; MTA-STS Audit)
          </label>
          <input
            required
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
            className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-xl"
          />
        </div>
        <button
          type="submit"
          disabled={mut.isPending}
          className="px-5 py-2.5 rounded-xl bg-teal-600 hover:bg-teal-700 text-white text-xs font-semibold inline-flex items-center gap-2 shrink-0"
        >
          <MailCheck className="w-4 h-4" />
          {mut.isPending ? "Auditing DNS..." : "Audit Email Security"}
        </button>
      </form>

      {res && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="bg-white rounded-2xl border border-slate-200/80 p-5">
              <div className="text-xs text-slate-500 font-semibold">Spoofing Grade</div>
              <div className="mt-1 text-3xl font-extrabold text-teal-600">{res.grade}</div>
              <div className="text-xs text-slate-500 mt-0.5">Score: {res.score}/100</div>
            </div>
            <div className="bg-white rounded-2xl border border-slate-200/80 p-5">
              <div className="text-xs text-slate-500 font-semibold">SPF Policy</div>
              <div className="mt-1 text-sm font-bold text-[#081221]">
                {res.spf_record ? "Configured" : "Missing"}
              </div>
              <div className="text-[11px] font-mono text-slate-500 truncate mt-1">
                {res.spf_record || "None"}
              </div>
            </div>
            <div className="bg-white rounded-2xl border border-slate-200/80 p-5">
              <div className="text-xs text-slate-500 font-semibold">DMARC Policy</div>
              <div className="mt-1 text-sm font-bold text-[#081221]">
                {res.dmarc_record ? "Configured" : "Missing"}
              </div>
              <div className="text-[11px] font-mono text-slate-500 truncate mt-1">
                {res.dmarc_record || "None"}
              </div>
            </div>
            <div className="bg-white rounded-2xl border border-slate-200/80 p-5">
              <div className="text-xs text-slate-500 font-semibold">DKIM &amp; MTA-STS</div>
              <div className="mt-1 text-sm font-bold text-[#081221]">
                {res.dkim_selectors_found?.length ? `DKIM: ${res.dkim_selectors_found.join(", ")}` : "No common DKIM"}
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                MTA-STS: {res.mta_sts_record ? "Active" : "Not set"}
              </div>
            </div>
          </div>

          <div className="bg-white rounded-2xl border border-slate-200/80 p-5 text-xs space-y-1.5">
            <div className="font-bold text-sm text-[#081221]">MX Mail Exchangers</div>
            <div className="font-mono text-slate-600">
              {res.mx_records?.length ? res.mx_records.join(" • ") : "No MX records"}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ==================== 3. REMEDIATION HUB & CODE FIX ASSISTANT ==================== */
export function RemediationHubView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ["remediation-plan", activeOrgId],
    queryFn: () => api.getRemediationPlan(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const fixMut = useMutation({
    mutationFn: (id: string) => api.updateFindingStatus(activeOrgId!, id, "fixed", token!),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["remediation-plan", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["findings", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["overview", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["compliance", activeOrgId] });
    },
  });

  if (isLoading) return <div className="text-xs text-slate-500 p-6">Building remediation sprint plan...</div>;
  const items = data?.items ?? [];

  return (
    <div className="space-y-4">
      <div className="bg-white rounded-2xl border border-slate-200/80 p-5 flex items-center justify-between">
        <div>
          <h3 className="text-base font-bold text-[#081221] flex items-center gap-2">
            <Wrench className="w-4 h-4 text-teal-600" /> Prioritized Remediation Sprint ({items.length} Open)
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Ranked by business priority score with before/after secure code &amp; server configuration fixes.
          </p>
        </div>
      </div>

      {items.length === 0 ? (
        <div className="bg-white rounded-2xl border border-slate-200/80 p-8 text-center text-xs text-emerald-700 flex items-center justify-center gap-2">
          <CheckCircle2 className="w-4 h-4" /> Zero open vulnerabilities — your remediation queue is clean!
        </div>
      ) : (
        items.map((item) => (
          <div key={item.id} className="bg-white rounded-2xl border border-slate-200/80 p-5 shadow-xs space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="font-bold text-sm text-[#081221] flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-amber-600" />
                  <span>{item.title}</span>
                  {item.cwe_id && <span className="font-mono text-xs text-slate-500">({item.cwe_id})</span>}
                </div>
                <div className="font-mono text-slate-500 mt-0.5">
                  P={item.priority_score}/10 • {item.location}
                </div>
              </div>
              <button
                type="button"
                onClick={() => fixMut.mutate(item.id)}
                className="px-3.5 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white font-semibold"
              >
                ✓ Mark Fixed
              </button>
            </div>

            <div className="text-slate-700">{item.remediation}</div>

            {item.code_fix && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                <div className="rounded-xl bg-red-950 text-red-200 p-3 font-mono text-[11px]">
                  <div className="text-[10px] uppercase text-red-400 font-bold mb-1">Vulnerable Pattern</div>
                  <pre className="whitespace-pre-wrap">{item.code_fix.before}</pre>
                </div>
                <div className="rounded-xl bg-emerald-950 text-emerald-200 p-3 font-mono text-[11px]">
                  <div className="text-[10px] uppercase text-emerald-400 font-bold mb-1">Recommended Secure Fix</div>
                  <pre className="whitespace-pre-wrap">{item.code_fix.after}</pre>
                </div>
              </div>
            )}
          </div>
        ))
      )}
    </div>
  );
}

/* ==================== 4. CI/CD DEPLOYMENT SECURITY GATE ==================== */
export function CicdGatesView() {
  const { token, activeOrgId } = useAuthStore();
  const [maxCrit, setMaxCrit] = useState(0);
  const [maxHigh, setMaxHigh] = useState(3);
  const [provider, setProvider] = useState<"github" | "gitlab">("github");
  const [res, setRes] = useState<any | null>(null);
  const [copied, setCopied] = useState(false);

  const mut = useMutation({
    mutationFn: () =>
      api.evaluateCicdGate(activeOrgId!, { max_critical: maxCrit, max_high: maxHigh, provider }, token!),
    onSuccess: (data) => {
      setRes(data);
      setCopied(false);
    },
  });

  function copyYaml() {
    if (!res?.pipeline_yaml) return;
    navigator.clipboard?.writeText(res.pipeline_yaml);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-2xl border border-slate-200/80 p-6 shadow-xs space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-xs font-semibold text-slate-600 mb-1">Max Open Critical</label>
            <input
              type="number"
              min={0}
              value={maxCrit}
              onChange={(e) => setMaxCrit(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-xl"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-600 mb-1">Max Open High</label>
            <input
              type="number"
              min={0}
              value={maxHigh}
              onChange={(e) => setMaxHigh(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-xl"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-600 mb-1">CI/CD Provider</label>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value as "github" | "gitlab")}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-xl bg-white"
            >
              <option value="github">GitHub Actions</option>
              <option value="gitlab">GitLab CI</option>
            </select>
          </div>
          <button
            type="button"
            onClick={() => mut.mutate()}
            className="px-4 py-2.5 rounded-xl bg-[#081221] hover:bg-[#132c4d] text-white text-xs font-semibold inline-flex items-center justify-center gap-2"
          >
            <GitPullRequest className="w-4 h-4 text-teal-300" />
            Evaluate &amp; Generate YAML
          </button>
        </div>
      </div>

      {res && (
        <div className="space-y-4">
          <div
            className={`p-5 rounded-2xl border flex flex-wrap items-center justify-between gap-3 ${
              res.passed
                ? "bg-emerald-50 border-emerald-200 text-emerald-900"
                : "bg-red-50 border-red-200 text-red-900"
            }`}
          >
            <div className="font-bold text-base flex items-center gap-2">
              <Play className="w-4 h-4" /> {res.verdict}
            </div>
            <div className="text-xs font-mono">
              Open Critical: {res.open_critical}/{res.max_critical} • Open High: {res.open_high}/{res.max_high}
            </div>
          </div>

          <div className="bg-slate-950 text-emerald-200 rounded-2xl border border-slate-800 p-5 space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="text-teal-300 font-semibold uppercase tracking-wider">
                {provider === "github" ? ".github/workflows/securescan.yml" : ".gitlab-ci.yml"}
              </span>
              <button
                type="button"
                onClick={copyYaml}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white/10 hover:bg-white/20 text-white"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? "Copied" : "Copy YAML"}
              </button>
            </div>
            <pre className="text-xs font-mono leading-relaxed overflow-x-auto">{res.pipeline_yaml}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
