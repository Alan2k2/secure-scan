import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Award,
  BookOpen,
  Building2,
  CheckCircle2,
  ClipboardList,
  Download,
  FileCheck2,
  FileText,
  Plus,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from "lucide-react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

interface ViewProps {
  orgId: string;
  onNavigate?: (key: any) => void;
}

const SEV_BADGE: Record<string, string> = {
  critical: "bg-red-100 text-red-700 border-red-200",
  high: "bg-orange-100 text-orange-700 border-orange-200",
  medium: "bg-amber-100 text-amber-700 border-amber-200",
  low: "bg-sky-100 text-sky-700 border-sky-200",
};

const STATUS_BADGE: Record<string, string> = {
  completed: "bg-emerald-100 text-emerald-700",
  published: "bg-emerald-100 text-emerald-700",
  approved: "bg-emerald-100 text-emerald-700",
  closed: "bg-slate-100 text-slate-600",
  in_progress: "bg-sky-100 text-sky-700",
  in_review: "bg-sky-100 text-sky-700",
  mitigating: "bg-sky-100 text-sky-700",
  conditional: "bg-amber-100 text-amber-700",
  pending: "bg-amber-100 text-amber-700",
  under_review: "bg-amber-100 text-amber-700",
  draft: "bg-slate-100 text-slate-700",
  open: "bg-red-100 text-red-700",
  rejected: "bg-red-100 text-red-700",
  expired: "bg-red-100 text-red-700",
  accepted: "bg-purple-100 text-purple-700",
};

// ============================================================================
// 1. CISO COMMAND DESK (Daily Officer Briefing, SLA Tracker, Ops Checklist)
// ============================================================================
export function CisoCommandDeskView({ orgId, onNavigate }: ViewProps) {
  const token = useAuthStore((s) => s.token) || "";
  const qc = useQueryClient();
  const [cadenceFilter, setCadenceFilter] = useState("all");
  const [newTitle, setNewTitle] = useState("");
  const [newCategory, setNewCategory] = useState("SOC Operations");
  const [newCadence, setNewCadence] = useState("daily");
  const [newPriority, setNewPriority] = useState("high");
  const [boardBriefMsg, setBoardBriefMsg] = useState<string | null>(null);

  const briefingQuery = useQuery({
    queryKey: ["ciso-briefing", orgId],
    queryFn: () => api.getCisoBriefing(orgId, token),
    enabled: Boolean(orgId && token),
  });

  const checklistQuery = useQuery({
    queryKey: ["ciso-checklists", orgId],
    queryFn: () => api.listOfficerChecklists(orgId, token),
    enabled: Boolean(orgId && token),
  });

  const bootstrapMut = useMutation({
    mutationFn: () => api.bootstrapOfficerChecklists(orgId, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-checklists", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const createMut = useMutation({
    mutationFn: () =>
      api.createOfficerChecklist(
        orgId,
        { title: newTitle, category: newCategory, cadence: newCadence, priority: newPriority },
        token,
      ),
    onSuccess: () => {
      setNewTitle("");
      qc.invalidateQueries({ queryKey: ["ciso-checklists", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const updateMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.updateOfficerChecklist(orgId, id, { status }, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-checklists", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => api.deleteOfficerChecklist(orgId, id, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-checklists", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const handleDownloadBoardBrief = async () => {
    try {
      const res = await api.getExecutiveBoardReport(orgId, token);
      const blob = new Blob([res.markdown], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `CISO-Executive-Board-Brief-${new Date().toISOString().slice(0, 10)}.md`;
      a.click();
      URL.revokeObjectURL(url);
      setBoardBriefMsg("Executive Board Security Brief downloaded.");
      setTimeout(() => setBoardBriefMsg(null), 4000);
    } catch {
      setBoardBriefMsg("Failed to generate board brief.");
    }
  };

  const b = briefingQuery.data;
  const items = checklistQuery.data?.items || [];
  const filteredItems = cadenceFilter === "all" ? items : items.filter((i: any) => i.cadence === cadenceFilter);

  return (
    <div className="space-y-6">
      {/* Executive CISO Briefing Hero */}
      <div className="relative overflow-hidden rounded-2xl bg-[#091526] bg-gradient-to-r from-[#081221] via-[#0f2544] to-[#0a2f3d] border border-slate-800 p-6 text-white shadow-lg">
        <div className="absolute inset-0 cyber-grid-overlay pointer-events-none" />
        <div className="relative z-10 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full bg-emerald-500/15 border border-emerald-400/30 px-3 py-1 text-xs font-semibold text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" /> Office of the CISO — Live Officer Command Desk
            </div>
            <h2 className="mt-2.5 text-2xl font-bold tracking-tight text-white">
              {b?.organization_name || "Security Officer Operations"}
            </h2>
            <p className="mt-1 text-sm text-slate-300">
              SLA Compliance: <strong className="text-emerald-300">{b?.findings?.sla_compliance_pct ?? 100}%</strong> •
              MFA Adoption: <strong className="text-sky-300">{b?.governance?.mfa_adoption_pct ?? 100}%</strong> •
              Officer Checklist:{" "}
              <strong className="text-white">
                {b?.governance?.checklist_completed ?? 0}/{b?.governance?.checklist_total ?? 0}
              </strong>{" "}
              completed
            </p>
          </div>
          <div className="flex flex-wrap gap-2.5">
            <button
              onClick={handleDownloadBoardBrief}
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 px-4 py-2.5 text-xs font-semibold text-slate-950 shadow-sm"
            >
              <Download className="h-4 w-4" /> Export Board Security Brief (.md)
            </button>
            <button
              onClick={() => bootstrapMut.mutate()}
              disabled={bootstrapMut.isPending}
              className="inline-flex items-center gap-2 rounded-xl bg-white/15 hover:bg-white/25 border border-white/25 px-4 py-2.5 text-xs font-semibold text-white"
            >
              <Sparkles className="h-4 w-4" />
              {bootstrapMut.isPending ? "Loading..." : "Load Standard Officer Routine"}
            </button>
          </div>
        </div>
        {boardBriefMsg && (
          <div className="relative z-10 mt-3 rounded-lg bg-emerald-500/20 border border-emerald-400/30 px-3 py-1.5 text-xs text-emerald-200">
            {boardBriefMsg}
          </div>
        )}
      </div>

      {/* Officer KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-2xl bg-white border border-slate-200/80 border-t-4 border-t-emerald-500 p-5 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">SLA Compliance</p>
          <p className="mt-2 text-3xl font-extrabold text-slate-900">{b?.findings?.sla_compliance_pct ?? 100}%</p>
          <p className="mt-1 text-xs text-slate-500">{b?.findings?.sla_breaches_total ?? 0} finding(s) past SLA target</p>
        </div>
        <div className="rounded-2xl bg-white border border-slate-200/80 border-t-4 border-t-red-500 p-5 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Active Incidents & High Risks</p>
          <p className="mt-2 text-3xl font-extrabold text-red-600">
            {(b?.governance?.open_incidents ?? 0) + (b?.governance?.high_critical_risks ?? 0)}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {b?.governance?.open_incidents ?? 0} incident(s) • {b?.governance?.high_critical_risks ?? 0} high/crit risk(s)
          </p>
        </div>
        <div className="rounded-2xl bg-white border border-slate-200/80 border-t-4 border-t-amber-500 p-5 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Pending Waivers & Vendors</p>
          <p className="mt-2 text-3xl font-extrabold text-amber-600">{b?.governance?.pending_exceptions ?? 0}</p>
          <p className="mt-1 text-xs text-slate-500">
            Pending waivers • {b?.governance?.high_risk_vendors ?? 0} high-risk vendor(s)
          </p>
        </div>
        <div className="rounded-2xl bg-white border border-slate-200/80 border-t-4 border-t-sky-500 p-5 shadow-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Published Policies</p>
          <p className="mt-2 text-3xl font-extrabold text-sky-700">
            {b?.governance?.published_policies ?? 0} / {b?.governance?.total_policies ?? 0}
          </p>
          <p className="mt-1 text-xs text-slate-500">ISO 27001 / SOC 2 / NIST Governance</p>
        </div>
      </div>

      {/* Priorities + SLA Targets */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Executive Action Priorities</h3>
              <p className="text-xs text-slate-500">Live escalations requiring Cyber Security Officer attention</p>
            </div>
            <ShieldAlert className="h-5 w-5 text-red-500" />
          </div>
          {!b?.priorities?.length ? (
            <div className="rounded-xl bg-emerald-50 border border-emerald-200 p-4 text-xs text-emerald-800">
              All executive security guardrails are currently healthy. No immediate escalations pending.
            </div>
          ) : (
            <div className="space-y-2.5">
              {b.priorities.map((p: any, idx: number) => (
                <div
                  key={idx}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 rounded-xl border border-slate-200/80 p-3.5 hover:bg-slate-50"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                          SEV_BADGE[p.severity] || SEV_BADGE.medium
                        }`}
                      >
                        {p.severity}
                      </span>
                      <span className="text-sm font-semibold text-slate-900">{p.title}</span>
                    </div>
                    <p className="mt-1 text-xs text-slate-500">{p.detail}</p>
                  </div>
                  {onNavigate && (
                    <button
                      onClick={() => onNavigate(p.module)}
                      className="shrink-0 rounded-lg bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs font-semibold text-white"
                    >
                      Open Module
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm">
          <h3 className="text-sm font-bold text-slate-900">Remediation SLA Policy</h3>
          <p className="text-xs text-slate-500 mb-4">Live open findings vs. corporate SLA deadlines</p>
          <div className="space-y-3">
            {[
              { sev: "critical", label: "Critical (24h SLA)", color: "text-red-600" },
              { sev: "high", label: "High (7d SLA)", color: "text-orange-600" },
              { sev: "medium", label: "Medium (30d SLA)", color: "text-amber-600" },
              { sev: "low", label: "Low (90d SLA)", color: "text-sky-600" },
            ].map((row) => {
              const openCnt = b?.findings?.by_severity?.[row.sev] ?? 0;
              const breachCnt = b?.findings?.sla_breaches?.[row.sev] ?? 0;
              return (
                <div key={row.sev} className="flex items-center justify-between rounded-xl bg-slate-50 border border-slate-200/70 px-3.5 py-2.5">
                  <div>
                    <p className={`text-xs font-bold ${row.color}`}>{row.label}</p>
                    <p className="text-[11px] text-slate-500">{openCnt} open finding(s)</p>
                  </div>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                      breachCnt > 0 ? "bg-red-100 text-red-700" : "bg-emerald-100 text-emerald-700"
                    }`}
                  >
                    {breachCnt > 0 ? `${breachCnt} Breached` : "Within SLA"}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Officer Daily/Weekly/Monthly Checklist */}
      <div className="rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ClipboardList className="h-5 w-5 text-emerald-600" />
            <div>
              <h3 className="text-sm font-bold text-slate-900">Security Officer Operational Checklist</h3>
              <p className="text-xs text-slate-500">Daily, weekly, and monthly CISO & SOC shift verification activities</p>
            </div>
          </div>
          <div className="flex gap-1.5">
            {["all", "daily", "weekly", "monthly"].map((c) => (
              <button
                key={c}
                onClick={() => setCadenceFilter(c)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold capitalize ${
                  cadenceFilter === c ? "bg-slate-900 text-white" : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                }`}
              >
                {c}
              </button>
            ))}
          </div>
        </div>

        {/* Add Custom Officer Activity */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 rounded-xl bg-slate-50 border border-slate-200/80 p-3">
          <input
            value={newTitle}
            onChange={(e) => setNewTitle(e.target.value)}
            placeholder="Add custom security officer verification task..."
            className="md:col-span-5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <select
            value={newCategory}
            onChange={(e) => setNewCategory(e.target.value)}
            className="md:col-span-2 rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs"
          >
            <option>SOC Operations</option>
            <option>Vulnerability Mgmt</option>
            <option>Infrastructure</option>
            <option>Identity & Access</option>
            <option>GRC & Risk</option>
            <option>Vendor Risk</option>
          </select>
          <select
            value={newCadence}
            onChange={(e) => setNewCadence(e.target.value)}
            className="md:col-span-2 rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs"
          >
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="monthly">Monthly</option>
          </select>
          <select
            value={newPriority}
            onChange={(e) => setNewPriority(e.target.value)}
            className="md:col-span-1 rounded-lg border border-slate-300 bg-white px-2 py-2 text-xs"
          >
            <option value="critical">Crit</option>
            <option value="high">High</option>
            <option value="medium">Med</option>
          </select>
          <button
            onClick={() => newTitle.trim() && createMut.mutate()}
            disabled={!newTitle.trim() || createMut.isPending}
            className="md:col-span-2 inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" /> Add Task
          </button>
        </div>

        {/* Checklist Table */}
        {!filteredItems.length ? (
          <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center">
            <p className="text-sm font-medium text-slate-600">No officer checklist items yet.</p>
            <p className="mt-1 text-xs text-slate-500">
              Click <strong>Load Standard Officer Routine</strong> above to initialize daily/weekly/monthly CISO tasks.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {filteredItems.map((item: any) => (
              <div key={item.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3">
                <div className="flex items-start gap-3">
                  <button
                    onClick={() =>
                      updateMut.mutate({
                        id: item.id,
                        status: item.status === "completed" ? "pending" : "completed",
                      })
                    }
                    className={`mt-0.5 rounded-full p-1 ${
                      item.status === "completed"
                        ? "bg-emerald-100 text-emerald-700"
                        : "bg-slate-100 text-slate-400 hover:text-emerald-600"
                    }`}
                  >
                    <CheckCircle2 className="h-4 w-4" />
                  </button>
                  <div>
                    <p
                      className={`text-sm font-medium ${
                        item.status === "completed" ? "line-through text-slate-400" : "text-slate-900"
                      }`}
                    >
                      {item.title}
                    </p>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px]">
                      <span className="rounded bg-slate-100 px-2 py-0.5 font-semibold text-slate-600">
                        {item.category}
                      </span>
                      <span className="rounded bg-sky-50 px-2 py-0.5 font-semibold uppercase text-sky-700">
                        {item.cadence}
                      </span>
                      <span className={`rounded border px-2 py-0.5 font-semibold uppercase ${SEV_BADGE[item.priority] || SEV_BADGE.medium}`}>
                        {item.priority}
                      </span>
                      {item.completed_at && (
                        <span className="text-emerald-600">
                          Signed off {new Date(item.completed_at).toLocaleString()}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <select
                    value={item.status}
                    onChange={(e) => updateMut.mutate({ id: item.id, status: e.target.value })}
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium"
                  >
                    <option value="pending">Pending</option>
                    <option value="in_progress">In Progress</option>
                    <option value="completed">Completed</option>
                  </select>
                  <button
                    onClick={() => deleteMut.mutate(item.id)}
                    className="rounded-lg p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-600"
                    title="Delete task"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

// ============================================================================
// 2. ENTERPRISE RISK REGISTER & SECURITY WAIVERS / EXCEPTIONS
// ============================================================================
export function RiskRegisterView({ orgId }: ViewProps) {
  const token = useAuthStore((s) => s.token) || "";
  const qc = useQueryClient();

  const [riskTitle, setRiskTitle] = useState("");
  const [riskCategory, setRiskCategory] = useState("Application Security");
  const [riskAsset, setRiskAsset] = useState("");
  const [likelihood, setLikelihood] = useState(4);
  const [impact, setImpact] = useState(4);
  const [treatment, setTreatment] = useState("mitigate");
  const [mitigationPlan, setMitigationPlan] = useState("");

  const [excTitle, setExcTitle] = useState("");
  const [excControl, setExcControl] = useState("POL-002 / TLS 1.3");
  const [excJust, setExcJust] = useState("");
  const [excComp, setExcComp] = useState("");
  const [excExpires, setExcExpires] = useState(
    new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10),
  );

  const risksQuery = useQuery({
    queryKey: ["ciso-risks", orgId],
    queryFn: () => api.listRisks(orgId, token),
    enabled: Boolean(orgId && token),
  });

  const excQuery = useQuery({
    queryKey: ["ciso-exceptions", orgId],
    queryFn: () => api.listRiskExceptions(orgId, token),
    enabled: Boolean(orgId && token),
  });

  const createRiskMut = useMutation({
    mutationFn: () =>
      api.createRisk(
        orgId,
        {
          title: riskTitle,
          category: riskCategory,
          asset_ref: riskAsset || undefined,
          likelihood,
          impact,
          residual_likelihood: Math.max(1, likelihood - 1),
          residual_impact: impact,
          treatment,
          mitigation_plan: mitigationPlan || undefined,
        },
        token,
      ),
    onSuccess: () => {
      setRiskTitle("");
      setRiskAsset("");
      setMitigationPlan("");
      qc.invalidateQueries({ queryKey: ["ciso-risks", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const importMut = useMutation({
    mutationFn: () => api.importFindingsToRisks(orgId, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-risks", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const updateRiskMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.updateRisk(orgId, id, { status }, token),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ciso-risks", orgId] }),
  });

  const deleteRiskMut = useMutation({
    mutationFn: (id: string) => api.deleteRisk(orgId, id, token),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ciso-risks", orgId] }),
  });

  const createExcMut = useMutation({
    mutationFn: () =>
      api.createRiskException(
        orgId,
        {
          title: excTitle,
          control_ref: excControl,
          justification: excJust,
          compensating_controls: excComp,
          expires_at: excExpires,
        },
        token,
      ),
    onSuccess: () => {
      setExcTitle("");
      setExcJust("");
      setExcComp("");
      qc.invalidateQueries({ queryKey: ["ciso-exceptions", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const decideExcMut = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.decideRiskException(orgId, id, { status, approver: "Chief Security Officer" }, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-exceptions", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const risks = risksQuery.data?.items || [];
  const matrix = risksQuery.data?.matrix_5x5 || Array.from({ length: 5 }, () => [0, 0, 0, 0, 0]);
  const exceptions = excQuery.data?.items || [];

  const cellColor = (l: number, i: number) => {
    const score = l * i;
    if (score >= 15) return "bg-red-500/90 text-white";
    if (score >= 10) return "bg-orange-400/90 text-white";
    if (score >= 5) return "bg-amber-300/90 text-slate-900";
    return "bg-emerald-200/90 text-emerald-950";
  };

  return (
    <div className="space-y-6">
      {/* Top Grid: 5x5 Matrix + Add Risk Form */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">5×5 Residual Risk Matrix</h3>
              <p className="text-xs text-slate-500">Likelihood (Y) × Impact (X) for open enterprise risks</p>
            </div>
            <Scale className="h-5 w-5 text-slate-600" />
          </div>
          <div className="space-y-1.5">
            {[5, 4, 3, 2, 1].map((l) => (
              <div key={l} className="grid grid-cols-6 gap-1.5 items-center">
                <span className="text-[11px] font-bold text-slate-500 text-right pr-1">L{l}</span>
                {[1, 2, 3, 4, 5].map((i) => {
                  const count = matrix[l - 1]?.[i - 1] ?? 0;
                  return (
                    <div
                      key={i}
                      className={`flex h-10 items-center justify-center rounded-lg text-xs font-bold ${cellColor(l, i)} ${
                        count > 0 ? "ring-2 ring-slate-900" : "opacity-60"
                      }`}
                      title={`Likelihood ${l} × Impact ${i} = ${l * i} (${count} risk(s))`}
                    >
                      {count > 0 ? count : "·"}
                    </div>
                  );
                })}
              </div>
            ))}
            <div className="grid grid-cols-6 gap-1.5 pt-1 text-center text-[11px] font-bold text-slate-500">
              <span />
              <span>I1</span>
              <span>I2</span>
              <span>I3</span>
              <span>I4</span>
              <span>I5</span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-7 rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Log Enterprise Cyber Risk</h3>
              <p className="text-xs text-slate-500">Track organizational risk scenarios or sync directly from live findings</p>
            </div>
            <button
              onClick={() => importMut.mutate()}
              disabled={importMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
              {importMut.isPending ? "Importing..." : "Import Critical/High Findings"}
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            <input
              value={riskTitle}
              onChange={(e) => setRiskTitle(e.target.value)}
              placeholder="Risk title (e.g., Unpatched WordPress Plugin RCE Exposure)"
              className="sm:col-span-2 rounded-lg border border-slate-300 px-3 py-2 text-xs"
            />
            <select
              value={riskCategory}
              onChange={(e) => setRiskCategory(e.target.value)}
              className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
            >
              <option>Application Security</option>
              <option>Infrastructure & SSH</option>
              <option>Identity & Access</option>
              <option>Data Privacy & Encryption</option>
              <option>Third-Party / Supply Chain</option>
              <option>Compliance & Legal</option>
            </select>
            <input
              value={riskAsset}
              onChange={(e) => setRiskAsset(e.target.value)}
              placeholder="Affected asset / domain / server"
              className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
            />
            <div className="flex items-center gap-2 text-xs">
              <label className="text-slate-600 font-medium">Likelihood (1-5):</label>
              <input
                type="number"
                min={1}
                max={5}
                value={likelihood}
                onChange={(e) => setLikelihood(Number(e.target.value))}
                className="w-16 rounded-lg border border-slate-300 px-2 py-1.5 text-xs"
              />
              <label className="text-slate-600 font-medium">Impact (1-5):</label>
              <input
                type="number"
                min={1}
                max={5}
                value={impact}
                onChange={(e) => setImpact(Number(e.target.value))}
                className="w-16 rounded-lg border border-slate-300 px-2 py-1.5 text-xs"
              />
            </div>
            <select
              value={treatment}
              onChange={(e) => setTreatment(e.target.value)}
              className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
            >
              <option value="mitigate">Treatment: Mitigate</option>
              <option value="accept">Treatment: Accept</option>
              <option value="transfer">Treatment: Transfer (Insurance)</option>
              <option value="avoid">Treatment: Avoid</option>
            </select>
            <input
              value={mitigationPlan}
              onChange={(e) => setMitigationPlan(e.target.value)}
              placeholder="Mitigation plan & compensating controls..."
              className="sm:col-span-2 rounded-lg border border-slate-300 px-3 py-2 text-xs"
            />
          </div>
          <button
            onClick={() => riskTitle.trim() && createRiskMut.mutate()}
            disabled={!riskTitle.trim() || createRiskMut.isPending}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" /> Add to Risk Register
          </button>
        </div>
      </div>

      {/* Risk Register Table */}
      <div className="rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm">
        <h3 className="text-sm font-bold text-slate-900 mb-3">Enterprise Risk Register ({risks.length})</h3>
        {!risks.length ? (
          <p className="text-xs text-slate-500">No enterprise risks logged yet. Add one above or click Import Critical/High Findings.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Code</th>
                  <th className="py-2 pr-3">Risk Scenario</th>
                  <th className="py-2 pr-3">Inherent / Residual</th>
                  <th className="py-2 pr-3">Treatment</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {risks.map((r: any) => (
                  <tr key={r.id}>
                    <td className="py-2.5 pr-3 font-mono font-bold text-slate-700">{r.risk_code}</td>
                    <td className="py-2.5 pr-3">
                      <p className="font-semibold text-slate-900">{r.title}</p>
                      <p className="text-[11px] text-slate-500">
                        {r.category} {r.asset_ref ? `• ${r.asset_ref}` : ""} {r.due_date ? `• Due ${r.due_date}` : ""}
                      </p>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span className="font-bold text-slate-700">{r.inherent_score}</span> →{" "}
                      <span className={`rounded-full border px-2 py-0.5 font-bold ${SEV_BADGE[r.risk_level] || SEV_BADGE.medium}`}>
                        {r.residual_score} ({r.risk_level})
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 capitalize text-slate-700">{r.treatment}</td>
                    <td className="py-2.5 pr-3">
                      <select
                        value={r.status}
                        onChange={(e) => updateRiskMut.mutate({ id: r.id, status: e.target.value })}
                        className="rounded-lg border border-slate-200 px-2 py-1 text-xs font-medium"
                      >
                        <option value="open">Open</option>
                        <option value="mitigating">Mitigating</option>
                        <option value="accepted">Accepted</option>
                        <option value="closed">Closed</option>
                      </select>
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        onClick={() => deleteRiskMut.mutate(r.id)}
                        className="rounded-lg p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-600"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Formal Security Exceptions & Waivers */}
      <div className="rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm space-y-4">
        <div className="flex items-center gap-2">
          <AlertTriangle className="h-5 w-5 text-amber-500" />
          <div>
            <h3 className="text-sm font-bold text-slate-900">Security Waivers & Risk Exceptions ({exceptions.length})</h3>
            <p className="text-xs text-slate-500">Time-bound exceptions with mandatory compensating controls & CISO approval</p>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 rounded-xl bg-slate-50 border border-slate-200/80 p-3">
          <input
            value={excTitle}
            onChange={(e) => setExcTitle(e.target.value)}
            placeholder="Waiver title (e.g., Legacy Webhook Endpoint Without HSTS)"
            className="md:col-span-4 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            value={excControl}
            onChange={(e) => setExcControl(e.target.value)}
            placeholder="Policy / Control ref"
            className="md:col-span-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            value={excJust}
            onChange={(e) => setExcJust(e.target.value)}
            placeholder="Business justification"
            className="md:col-span-3 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            type="date"
            value={excExpires}
            onChange={(e) => setExcExpires(e.target.value)}
            className="md:col-span-3 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            value={excComp}
            onChange={(e) => setExcComp(e.target.value)}
            placeholder="Compensating controls (e.g., IP allowlist + WAF rate limit + weekly log audit)"
            className="md:col-span-9 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <button
            onClick={() => excTitle.trim() && excJust.trim() && excComp.trim() && createExcMut.mutate()}
            disabled={!excTitle.trim() || !excJust.trim() || !excComp.trim() || createExcMut.isPending}
            className="md:col-span-3 rounded-lg bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            Submit Waiver Request
          </button>
        </div>

        <div className="space-y-2.5">
          {exceptions.map((e: any) => (
            <div key={e.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-slate-200/80 p-3.5">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${STATUS_BADGE[e.status] || "bg-slate-100 text-slate-700"}`}>
                    {e.status}
                  </span>
                  <span className="text-sm font-semibold text-slate-900">{e.title}</span>
                  <span className="font-mono text-[11px] text-slate-500">({e.control_ref})</span>
                </div>
                <p className="mt-1 text-xs text-slate-600">
                  <strong>Compensating Controls:</strong> {e.compensating_controls} • <strong>Expires:</strong> {e.expires_at}
                </p>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  onClick={() => decideExcMut.mutate({ id: e.id, status: "approved" })}
                  className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-2.5 py-1.5 text-xs font-semibold text-white"
                >
                  Approve
                </button>
                <button
                  onClick={() => decideExcMut.mutate({ id: e.id, status: "rejected" })}
                  className="rounded-lg bg-red-600 hover:bg-red-500 px-2.5 py-1.5 text-xs font-semibold text-white"
                >
                  Reject
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 3. CORPORATE SECURITY POLICIES & GOVERNANCE LIBRARY
// ============================================================================
export function PolicyGovernanceView({ orgId }: ViewProps) {
  const token = useAuthStore((s) => s.token) || "";
  const qc = useQueryClient();

  const [code, setCode] = useState("POL-007");
  const [title, setTitle] = useState("");
  const [category, setCategory] = useState("Governance");
  const [frameworks, setFrameworks] = useState("ISO 27001, SOC 2, NIST CSF");
  const [content, setContent] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const policiesQuery = useQuery({
    queryKey: ["ciso-policies", orgId],
    queryFn: () => api.listPolicies(orgId, token),
    enabled: Boolean(orgId && token),
  });

  const bootstrapMut = useMutation({
    mutationFn: () => api.bootstrapPolicies(orgId, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-policies", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const createMut = useMutation({
    mutationFn: () =>
      api.createPolicy(orgId, { policy_code: code, title, category, frameworks, content }, token),
    onSuccess: () => {
      setTitle("");
      setContent("");
      qc.invalidateQueries({ queryKey: ["ciso-policies", orgId] });
    },
  });

  const updateMut = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: any }) =>
      api.updatePolicy(orgId, id, payload, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-policies", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => api.deletePolicy(orgId, id, token),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ciso-policies", orgId] }),
  });

  const policies = policiesQuery.data?.items || [];

  return (
    <div className="space-y-6">
      <div className="rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <BookOpen className="h-5 w-5 text-emerald-600" />
            <div>
              <h3 className="text-sm font-bold text-slate-900">Corporate Security Policy Library</h3>
              <p className="text-xs text-slate-500">Author, publish, version, and track officer/staff policy attestations</p>
            </div>
          </div>
          <button
            onClick={() => bootstrapMut.mutate()}
            disabled={bootstrapMut.isPending}
            className="inline-flex items-center gap-2 rounded-xl bg-slate-900 hover:bg-slate-800 px-4 py-2 text-xs font-semibold text-white"
          >
            <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
            {bootstrapMut.isPending ? "Bootstrapping..." : "Bootstrap ISO 27001 / SOC 2 Core Policies"}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 rounded-xl bg-slate-50 border border-slate-200/80 p-3">
          <input
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder="POL-007"
            className="md:col-span-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-mono"
          />
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Policy Title (e.g., Data Classification & Encryption Standard)"
            className="md:col-span-4 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            placeholder="Category"
            className="md:col-span-3 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            value={frameworks}
            onChange={(e) => setFrameworks(e.target.value)}
            placeholder="Frameworks (ISO 27001, SOC 2)"
            className="md:col-span-3 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <textarea
            value={content}
            onChange={(e) => setContent(e.target.value)}
            rows={2}
            placeholder="Policy scope, mandatory technical controls, enforcement & review cadence..."
            className="md:col-span-10 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <button
            onClick={() => title.trim() && content.trim() && createMut.mutate()}
            disabled={!title.trim() || !content.trim() || createMut.isPending}
            className="md:col-span-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            Create Draft
          </button>
        </div>

        <div className="space-y-3">
          {policies.map((p: any) => (
            <div key={p.id} className="rounded-xl border border-slate-200/80 p-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-bold text-slate-700">{p.policy_code}</span>
                    <span className="text-sm font-bold text-slate-900">{p.title}</span>
                    <span className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${STATUS_BADGE[p.status] || "bg-slate-100 text-slate-700"}`}>
                      {p.status}
                    </span>
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600">
                      v{p.version}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    Frameworks: <strong>{p.frameworks}</strong> • Attestations: <strong>{p.acknowledgments}</strong>
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    onClick={() => setExpandedId(expandedId === p.id ? null : p.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                  >
                    <FileText className="h-3.5 w-3.5" /> {expandedId === p.id ? "Hide" : "Read"}
                  </button>
                  {p.status !== "published" && (
                    <button
                      onClick={() => updateMut.mutate({ id: p.id, payload: { status: "published" } })}
                      className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-2.5 py-1.5 text-xs font-semibold text-white"
                    >
                      Publish
                    </button>
                  )}
                  <button
                    onClick={() => updateMut.mutate({ id: p.id, payload: { increment_ack: true } })}
                    className="inline-flex items-center gap-1 rounded-lg bg-slate-900 hover:bg-slate-800 px-2.5 py-1.5 text-xs font-semibold text-white"
                  >
                    <FileCheck2 className="h-3.5 w-3.5" /> Attest (+1)
                  </button>
                  <button
                    onClick={() => deleteMut.mutate(p.id)}
                    className="rounded-lg p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-600"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
              {expandedId === p.id && (
                <div className="mt-3 rounded-lg bg-slate-50 border border-slate-200/70 p-3 text-xs leading-relaxed text-slate-700 whitespace-pre-wrap">
                  {p.content}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 4. VENDOR RISK (TPRM) & MULTI-FRAMEWORK AUDIT READINESS
// ============================================================================
export function VendorComplianceView({ orgId }: ViewProps) {
  const token = useAuthStore((s) => s.token) || "";
  const qc = useQueryClient();

  const [vendorName, setVendorName] = useState("");
  const [serviceCategory, setServiceCategory] = useState("Cloud Hosting");
  const [criticality, setCriticality] = useState("high");
  const [dataClass, setDataClass] = useState("confidential");
  const [soc2, setSoc2] = useState(true);
  const [iso, setIso] = useState(false);
  const [dpa, setDpa] = useState(true);
  const [notes, setNotes] = useState("");

  const fwQuery = useQuery({
    queryKey: ["ciso-frameworks", orgId],
    queryFn: () => api.getFrameworkReadiness(orgId, token),
    enabled: Boolean(orgId && token),
  });

  const vendorsQuery = useQuery({
    queryKey: ["ciso-vendors", orgId],
    queryFn: () => api.listVendors(orgId, token),
    enabled: Boolean(orgId && token),
  });

  const createVendorMut = useMutation({
    mutationFn: () =>
      api.createVendor(
        orgId,
        {
          vendor_name: vendorName,
          service_category: serviceCategory,
          criticality,
          data_classification: dataClass,
          soc2_certified: soc2,
          iso27001_certified: iso,
          dpa_signed: dpa,
          notes: notes || undefined,
        },
        token,
      ),
    onSuccess: () => {
      setVendorName("");
      setNotes("");
      qc.invalidateQueries({ queryKey: ["ciso-vendors", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-frameworks", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-briefing", orgId] });
    },
  });

  const updateVendorMut = useMutation({
    mutationFn: ({ id, payload }: { id: string; payload: any }) =>
      api.updateVendor(orgId, id, payload, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-vendors", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-frameworks", orgId] });
    },
  });

  const deleteVendorMut = useMutation({
    mutationFn: (id: string) => api.deleteVendor(orgId, id, token),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ciso-vendors", orgId] });
      qc.invalidateQueries({ queryKey: ["ciso-frameworks", orgId] });
    },
  });

  const frameworks = fwQuery.data?.frameworks || [];
  const vendors = vendorsQuery.data?.items || [];

  return (
    <div className="space-y-6">
      {/* Multi-Framework Audit Readiness */}
      <div className="rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm">
        <div className="flex items-center gap-2.5 mb-4">
          <Award className="h-5 w-5 text-emerald-600" />
          <div>
            <h3 className="text-sm font-bold text-slate-900">Multi-Framework Audit Readiness</h3>
            <p className="text-xs text-slate-500">Live readiness across ISO 27001, SOC 2, NIST CSF 2.0, PCI-DSS v4.0, and GDPR</p>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {frameworks.map((fw: any) => (
            <div key={fw.code} className="rounded-xl border border-slate-200/80 p-4 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-bold text-slate-500">{fw.code}</span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                      fw.readiness_pct >= 80
                        ? "bg-emerald-100 text-emerald-700"
                        : fw.readiness_pct >= 55
                        ? "bg-amber-100 text-amber-700"
                        : "bg-red-100 text-red-700"
                    }`}
                  >
                    {fw.status}
                  </span>
                </div>
                <p className="mt-1 text-sm font-bold text-slate-900">{fw.name}</p>
                <p className="text-[11px] text-slate-500">{fw.domain_focus}</p>
                <div className="mt-3">
                  <div className="flex justify-between text-xs font-bold mb-1">
                    <span className="text-slate-600">Readiness</span>
                    <span className="text-slate-900">{fw.readiness_pct}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-slate-100 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${
                        fw.readiness_pct >= 80 ? "bg-emerald-500" : fw.readiness_pct >= 55 ? "bg-amber-500" : "bg-red-500"
                      }`}
                      style={{ width: `${fw.readiness_pct}%` }}
                    />
                  </div>
                </div>
              </div>
              {fw.gaps?.length > 0 && (
                <ul className="mt-3 space-y-1 border-t border-slate-100 pt-2 text-[11px] text-slate-600 list-disc pl-4">
                  {fw.gaps.slice(0, 3).map((g: string, idx: number) => (
                    <li key={idx}>{g}</li>
                  ))}
                </ul>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* Third-Party Vendor Risk Management (TPRM) */}
      <div className="rounded-2xl bg-white border border-slate-200/80 p-5 shadow-sm space-y-4">
        <div className="flex items-center gap-2.5">
          <Building2 className="h-5 w-5 text-sky-600" />
          <div>
            <h3 className="text-sm font-bold text-slate-900">Third-Party Vendor Risk Management (TPRM)</h3>
            <p className="text-xs text-slate-500">Assess SaaS, cloud, hosting, and payment vendors with automatic risk scoring</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 rounded-xl bg-slate-50 border border-slate-200/80 p-3">
          <input
            value={vendorName}
            onChange={(e) => setVendorName(e.target.value)}
            placeholder="Vendor name (e.g., AWS, Stripe, Cloudflare, Hostinger)"
            className="md:col-span-3 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            value={serviceCategory}
            onChange={(e) => setServiceCategory(e.target.value)}
            placeholder="Service category"
            className="md:col-span-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <select
            value={criticality}
            onChange={(e) => setCriticality(e.target.value)}
            className="md:col-span-2 rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs"
          >
            <option value="critical">Tier: Critical</option>
            <option value="high">Tier: High</option>
            <option value="medium">Tier: Medium</option>
            <option value="low">Tier: Low</option>
          </select>
          <select
            value={dataClass}
            onChange={(e) => setDataClass(e.target.value)}
            className="md:col-span-2 rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs"
          >
            <option value="restricted">Data: Restricted / PII</option>
            <option value="confidential">Data: Confidential</option>
            <option value="internal">Data: Internal</option>
            <option value="public">Data: Public</option>
          </select>
          <div className="md:col-span-3 flex items-center gap-3 px-2 text-xs font-medium text-slate-700">
            <label className="inline-flex items-center gap-1">
              <input type="checkbox" checked={soc2} onChange={(e) => setSoc2(e.target.checked)} /> SOC 2
            </label>
            <label className="inline-flex items-center gap-1">
              <input type="checkbox" checked={iso} onChange={(e) => setIso(e.target.checked)} /> ISO 27001
            </label>
            <label className="inline-flex items-center gap-1">
              <input type="checkbox" checked={dpa} onChange={(e) => setDpa(e.target.checked)} /> DPA
            </label>
          </div>
          <input
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Due diligence notes, sub-processors, or remediation conditions..."
            className="md:col-span-9 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <button
            onClick={() => vendorName.trim() && createVendorMut.mutate()}
            disabled={!vendorName.trim() || createVendorMut.isPending}
            className="md:col-span-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            Assess & Add Vendor
          </button>
        </div>

        {!vendors.length ? (
          <p className="text-xs text-slate-500">No third-party vendors assessed yet. Add your cloud, email, or payment vendors above.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Vendor</th>
                  <th className="py-2 pr-3">Tier & Data</th>
                  <th className="py-2 pr-3">Assurances</th>
                  <th className="py-2 pr-3">Risk Score</th>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {vendors.map((v: any) => (
                  <tr key={v.id}>
                    <td className="py-2.5 pr-3">
                      <p className="font-semibold text-slate-900">{v.vendor_name}</p>
                      <p className="text-[11px] text-slate-500">{v.service_category}</p>
                    </td>
                    <td className="py-2.5 pr-3 capitalize">
                      <span className="font-semibold text-slate-700">{v.criticality}</span> • {v.data_classification}
                    </td>
                    <td className="py-2.5 pr-3 space-x-1.5">
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${v.soc2_certified ? "bg-emerald-100 text-emerald-700" : "bg-slate-100 text-slate-400"}`}>
                        SOC2
                      </span>
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${v.iso27001_certified ? "bg-emerald-100 text-emerald-700" : "bg-slate-100 text-slate-400"}`}>
                        ISO27001
                      </span>
                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${v.dpa_signed ? "bg-emerald-100 text-emerald-700" : "bg-red-100 text-red-700"}`}>
                        DPA
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span className={`rounded-full border px-2.5 py-0.5 font-bold ${SEV_BADGE[v.risk_tier] || SEV_BADGE.medium}`}>
                        {v.risk_score}/100 ({v.risk_tier})
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <select
                        value={v.status}
                        onChange={(e) => updateVendorMut.mutate({ id: v.id, payload: { status: e.target.value } })}
                        className="rounded-lg border border-slate-200 px-2 py-1 text-xs font-medium"
                      >
                        <option value="approved">Approved</option>
                        <option value="conditional">Conditional</option>
                        <option value="under_review">Under Review</option>
                        <option value="rejected">Rejected</option>
                      </select>
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        onClick={() => deleteVendorMut.mutate(v.id)}
                        className="rounded-lg p-1.5 text-slate-400 hover:bg-red-50 hover:text-red-600"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
