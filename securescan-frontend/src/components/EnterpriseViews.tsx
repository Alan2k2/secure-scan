import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bell,
  CheckCircle2,
  ClipboardCheck,
  Radar,
  Send,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

/* ==================== RECON & PORT EXPOSURE SCANNER ==================== */
export function ReconPortsView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [target, setTarget] = useState("nubicus.com");
  const [result, setResult] = useState<any | null>(null);

  const scanMut = useMutation({
    mutationFn: () => api.runReconScan(activeOrgId!, target, token!),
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
            Target Domain or Public IP (Checks 10 Common Ports, Tech Stack, robots.txt &amp; security.txt)
          </label>
          <input
            required
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="example.com or 187.127.139.27"
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <button
          type="submit"
          disabled={scanMut.isPending}
          className="px-5 py-2 rounded-lg bg-[#1d9a82] hover:bg-[#17826d] text-white text-sm font-semibold inline-flex items-center gap-2 shrink-0"
        >
          <Radar className="w-4 h-4" />
          {scanMut.isPending ? "Scanning..." : "Run Recon & Port Scan"}
        </button>
      </form>

      {scanMut.isError && (
        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-xs text-red-700">
          {(scanMut.error as Error)?.message}
        </div>
      )}

      {result && (
        <div className="space-y-4">
          <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#0f2136]">
              Public Port Exposure — {result.target}
            </h3>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
              {result.ports.map((p: any) => (
                <div
                  key={p.port}
                  className={`p-3 rounded-lg border ${
                    p.is_open
                      ? p.risky_if_public
                        ? "bg-red-50 border-red-200 text-red-900"
                        : "bg-emerald-50 border-emerald-200 text-emerald-900"
                      : "bg-slate-50 border-slate-200 text-slate-400"
                  }`}
                >
                  <div className="font-mono font-bold">
                    :{p.port} ({p.service})
                  </div>
                  <div className="mt-0.5 font-semibold">
                    {p.is_open ? (p.risky_if_public ? "OPEN (RISKY)" : "OPEN") : "Closed"}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-white rounded-xl border border-slate-200 p-5 space-y-2 text-xs">
            <h3 className="text-sm font-semibold text-[#0f2136]">Technology Fingerprint &amp; Governance</h3>
            <div className="flex flex-wrap gap-1.5">
              {result.technologies.map((t: string) => (
                <span key={t} className="px-2.5 py-0.5 rounded-full bg-slate-100 border border-slate-200 font-medium text-slate-700">
                  {t}
                </span>
              ))}
            </div>
            <div className="pt-2 flex gap-4 text-slate-600">
              <span>robots.txt: <strong>{result.has_robots_txt ? "Present" : "Missing"}</strong></span>
              <span>/.well-known/security.txt: <strong>{result.has_security_txt ? "Present" : "Missing"}</strong></span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/* ==================== OWASP TOP 10 & ASVS COMPLIANCE SCORECARD ==================== */
export function ComplianceView() {
  const { token, activeOrgId } = useAuthStore();

  const { data: card, isLoading } = useQuery({
    queryKey: ["compliance", activeOrgId],
    queryFn: () => api.getComplianceScorecard(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  if (isLoading || !card) {
    return <div className="p-6 text-xs text-slate-500">Calculating OWASP compliance posture...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="bg-white rounded-xl border border-slate-200 p-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-base font-semibold text-[#0f2136] flex items-center gap-2">
            <ClipboardCheck className="w-5 h-5 text-[#1d9a82]" /> {card.framework}
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Live mapping of open workspace findings &amp; vulnerable components against OWASP Top 10 controls.
          </p>
        </div>
        <div className="text-right">
          <div className="text-3xl font-bold text-[#1d9a82]">{card.overall_score_pct}%</div>
          <div className="text-xs text-slate-500">
            {card.passing_controls} / {card.total_controls} controls passing
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {card.controls.map((c: any) => (
          <div
            key={c.code}
            className={`p-5 rounded-xl border bg-white space-y-2 ${
              c.status === "pass"
                ? "border-emerald-200"
                : c.status === "warn"
                  ? "border-amber-200"
                  : "border-red-200"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold text-sm text-[#0f2136]">
                <span className="font-mono text-[#1d9a82] mr-1.5">{c.code}</span>
                {c.title}
              </div>
              {c.status === "pass" ? (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-800">
                  <CheckCircle2 className="w-3.5 h-3.5" /> PASS
                </span>
              ) : (
                <span
                  className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                    c.status === "fail" ? "bg-red-100 text-red-800" : "bg-amber-100 text-amber-800"
                  }`}
                >
                  <ShieldAlert className="w-3.5 h-3.5" /> {c.open_issues} issue(s)
                </span>
              )}
            </div>
            {c.sample_titles?.length > 0 && (
              <ul className="text-xs text-slate-600 list-disc pl-4 space-y-0.5">
                {c.sample_titles.map((t: string, i: number) => (
                  <li key={i}>{t}</li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

/* ==================== ALERTS & WEBHOOK INTEGRATIONS ==================== */
export function AlertsWebhooksView() {
  const { token, activeOrgId } = useAuthStore();
  const qc = useQueryClient();
  const [channelType, setChannelType] = useState("slack");
  const [name, setName] = useState("");
  const [destination, setDestination] = useState("");
  const [minSeverity, setMinSeverity] = useState("high");
  const [testMsg, setTestMsg] = useState<string | null>(null);

  const { data: channels = [] } = useQuery({
    queryKey: ["alert-channels", activeOrgId],
    queryFn: () => api.listAlertChannels(activeOrgId!, token!),
    enabled: Boolean(token && activeOrgId),
  });

  const createMut = useMutation({
    mutationFn: () =>
      api.createAlertChannel(
        activeOrgId!,
        { channel_type: channelType, name, destination, min_severity: minSeverity },
        token!,
      ),
    onSuccess: () => {
      setName("");
      setDestination("");
      qc.invalidateQueries({ queryKey: ["alert-channels", activeOrgId] });
      qc.invalidateQueries({ queryKey: ["audit-logs", activeOrgId] });
    },
  });

  const testMut = useMutation({
    mutationFn: (id: string) => api.testAlertChannel(activeOrgId!, id, token!),
    onSuccess: (res) => setTestMsg(res.message),
  });

  const delMut = useMutation({
    mutationFn: (id: string) => api.deleteAlertChannel(activeOrgId!, id, token!),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["alert-channels", activeOrgId] }),
  });

  return (
    <div className="space-y-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          createMut.mutate();
        }}
        className="bg-white rounded-xl border border-slate-200 p-5 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
      >
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Channel</label>
          <select
            value={channelType}
            onChange={(e) => setChannelType(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
          >
            <option value="slack">Slack Webhook</option>
            <option value="discord">Discord Webhook</option>
            <option value="teams">Microsoft Teams</option>
            <option value="email">Security Email</option>
            <option value="webhook">Custom Webhook</option>
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Label</label>
          <input
            required
            placeholder="SecOps #alerts"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Webhook URL / Email</label>
          <input
            required
            placeholder="https://hooks.slack.com/..."
            value={destination}
            onChange={(e) => setDestination(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
          />
        </div>
        <div>
          <label className="block text-xs font-medium text-slate-600 mb-1">Min Severity</label>
          <select
            value={minSeverity}
            onChange={(e) => setMinSeverity(e.target.value)}
            className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
          >
            <option value="critical">Critical only</option>
            <option value="high">High &amp; Critical</option>
            <option value="medium">Medium+</option>
            <option value="low">All findings</option>
          </select>
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-[#0f2136] text-white text-sm font-semibold hover:bg-[#1a3552]"
        >
          Add Channel
        </button>
      </form>

      {testMsg && (
        <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800">
          {testMsg}
        </div>
      )}

      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center gap-2">
          <Bell className="w-4 h-4 text-[#1d9a82]" />
          <h3 className="text-sm font-semibold text-[#0f2136]">Configured Alert Channels ({channels.length})</h3>
        </div>
        {channels.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No alert channels configured yet. Add a Slack, Discord, Teams, or Email channel above.
          </div>
        ) : (
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500 uppercase">
              <tr>
                <th className="px-5 py-3">Channel</th>
                <th className="px-5 py-3">Destination</th>
                <th className="px-5 py-3">Threshold</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {channels.map((ch) => (
                <tr key={ch.id}>
                  <td className="px-5 py-3 font-semibold text-[#0f2136]">
                    {ch.name} <span className="text-xs text-slate-500 uppercase">({ch.channel_type})</span>
                  </td>
                  <td className="px-5 py-3 font-mono text-xs text-slate-600 truncate max-w-xs">
                    {ch.destination}
                  </td>
                  <td className="px-5 py-3 text-xs capitalize">{ch.min_severity}+</td>
                  <td className="px-5 py-3 text-right space-x-2">
                    <button
                      onClick={() => testMut.mutate(ch.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-[#1d9a82] text-white text-xs font-semibold hover:bg-[#17826d]"
                    >
                      <Send className="w-3 h-3" /> Test
                    </button>
                    <button
                      onClick={() => delMut.mutate(ch.id)}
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
