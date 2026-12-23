import { useState } from "react";
import { CheckCircle2, Lock, Mail, ShieldCheck, Sparkles } from "lucide-react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

export function AuthGate() {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("alan.nubicus@gmail.com");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [devCode, setDevCode] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [sendingOtp, setSendingOtp] = useState(false);

  const setSession = useAuthStore((s) => s.setSession);
  const sessionNotice = useAuthStore((s) => s.sessionNotice);

  async function handleSendEmailOtp() {
    setError(null);
    setInfo(null);
    setDevCode(null);
    if (!email || !password) {
      setError("Enter your email and password first, then click 'Send Code to Email'.");
      return;
    }
    setSendingOtp(true);
    try {
      const res = await api.sendEmailMfaCode({ email, password });
      setInfo(res.message);
      if (res.dev_code) setDevCode(res.dev_code);
    } catch (err: any) {
      setError(err.message || "Could not send MFA code");
    } finally {
      setSendingOtp(false);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res =
        mode === "login"
          ? await api.login({ email, password, mfa_code: mfaCode || undefined })
          : await api.register({
              email,
              password,
              full_name: fullName,
              organization_name: orgName,
            });
      setSession(res.access_token, res.user, res.organizations);
    } catch (err: any) {
      setError(err.message || "Authentication failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen grid grid-cols-1 lg:grid-cols-12 bg-[#07111f]">
      {/* Left Brand & Security Capabilities Showcase */}
      <div className="hidden lg:flex lg:col-span-6 xl:col-span-7 relative overflow-hidden flex-col justify-between p-12 text-white bg-[#07111f] bg-gradient-to-br from-[#07111f] via-[#0c2038] to-[#092935]">
        <div className="absolute inset-0 cyber-grid-overlay pointer-events-none" />
        <div className="absolute -top-24 -left-24 w-96 h-96 bg-teal-500/15 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute -bottom-24 right-0 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 flex items-center gap-3.5">
          <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-teal-400/20 to-emerald-500/10 border border-teal-400/40 flex items-center justify-center shadow-lg shadow-teal-950/50">
            <ShieldCheck className="w-6 h-6 text-teal-300" />
          </div>
          <div>
            <div className="text-xl font-extrabold tracking-tight">SecureScan</div>
            <div className="text-[11px] uppercase tracking-[0.2em] text-teal-300/80 font-semibold">
              Nubicus Security Platform
            </div>
          </div>
        </div>

        <div className="relative z-10 max-w-xl space-y-6">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-teal-400/10 border border-teal-400/30 text-teal-200 text-xs font-medium">
            <Sparkles className="w-3.5 h-3.5" />
            <span>Unified Defensive Security Operations • 23 Live Modules</span>
          </div>
          <h2 className="text-4xl font-extrabold tracking-tight leading-[1.15]">
            Complete visibility across your{" "}
            <span className="text-transparent bg-clip-text bg-gradient-to-r from-teal-300 to-emerald-400">
              websites, servers &amp; codebases.
            </span>
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            Audit live Linux servers over encrypted AsyncSSH, detect MySQL injections, WordPress
            plugin errors, webshells, exposed secrets, SSL/DNS gaps, and OWASP Top 10 compliance
            from one unified control plane.
          </p>

          <div className="grid grid-cols-2 gap-3 pt-2 text-xs text-slate-200">
            {[
              "Live AsyncSSH Domain & Codebase Audit",
              "Passive Web, API & Exposure Scanning",
              "YARA-Style Malware & SHA-256 FIM Vault",
              "Email OTP + TOTP Multi-Factor Auth",
            ].map((item) => (
              <div
                key={item}
                className="flex items-center gap-2.5 p-3 rounded-xl bg-white/5 border border-white/10 backdrop-blur-xs"
              >
                <CheckCircle2 className="w-4 h-4 text-teal-400 shrink-0" />
                <span>{item}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="relative z-10 text-xs text-slate-400 flex items-center justify-between border-t border-white/10 pt-5">
          <span>Prepared for Nubicus Consultancy Services Pvt Ltd</span>
          <span className="font-mono text-teal-300/80">OWASP ASVS • CVSS 4.0</span>
        </div>
      </div>

      {/* Right Authentication Card */}
      <div className="lg:col-span-6 xl:col-span-5 flex items-center justify-center p-6 sm:p-10 bg-[#f4f7fb]">
        <div className="w-full max-w-md bg-white rounded-2xl shadow-xl shadow-slate-900/10 border border-slate-200/80 p-8 space-y-6">
          <div className="space-y-1">
            <div className="flex items-center gap-2 lg:hidden mb-3">
              <ShieldCheck className="w-6 h-6 text-teal-600" />
              <span className="font-extrabold text-lg text-[#081221]">SecureScan</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-[#081221]">
              {mode === "login" ? "Welcome back" : "Create your workspace"}
            </h1>
            <p className="text-xs text-slate-500">
              {mode === "login"
                ? "Sign in with your administrator credentials and MFA verification code."
                : "Provision an isolated multi-tenant security workspace."}
            </p>
          </div>

          <div className="grid grid-cols-2 rounded-xl bg-slate-100 p-1 text-xs font-semibold">
            <button
              type="button"
              onClick={() => {
                setMode("login");
                setError(null);
                setInfo(null);
              }}
              className={`py-2 rounded-lg transition ${
                mode === "login"
                  ? "bg-white text-[#081221] shadow-xs"
                  : "text-slate-500 hover:text-slate-800"
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              onClick={() => {
                setMode("register");
                setError(null);
                setInfo(null);
              }}
              className={`py-2 rounded-lg transition ${
                mode === "register"
                  ? "bg-white text-[#081221] shadow-xs"
                  : "text-slate-500 hover:text-slate-800"
              }`}
            >
              Create workspace
            </button>
          </div>

          {sessionNotice && !error && (
            <div className="p-3 rounded-xl bg-amber-50 border border-amber-200 text-xs text-amber-800">
              {sessionNotice}
            </div>
          )}

          {error && (
            <div className="p-3 rounded-xl bg-red-50 border border-red-200 text-xs text-red-700 font-medium">
              {error}
            </div>
          )}

          {info && (
            <div className="p-3.5 rounded-xl bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 space-y-1">
              <div className="font-medium">{info}</div>
              {devCode && (
                <div className="font-mono text-sm font-bold text-[#081221] pt-1">
                  Dev MFA Code: {devCode}
                </div>
              )}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === "register" && (
              <>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1.5">Full name</label>
                  <input
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alan Shaju"
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-xl bg-slate-50/50 focus:bg-white"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-1.5">
                    Organization name
                  </label>
                  <input
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    placeholder="Nubicus Consultancy"
                    className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-xl bg-slate-50/50 focus:bg-white"
                  />
                </div>
              </>
            )}

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1.5">Email address</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-xl bg-slate-50/50 focus:bg-white"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-700 mb-1.5">Password</label>
              <input
                type="password"
                required
                minLength={10}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-xl bg-slate-50/50 focus:bg-white"
              />
            </div>

            {mode === "login" && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="block text-xs font-semibold text-slate-700">
                    MFA Code (Email OTP / TOTP)
                  </label>
                  <button
                    type="button"
                    onClick={handleSendEmailOtp}
                    disabled={sendingOtp}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-teal-50 hover:bg-teal-100 text-teal-700 border border-teal-200 text-xs font-semibold disabled:opacity-50"
                  >
                    <Mail className="w-3.5 h-3.5" />
                    {sendingOtp ? "Sending..." : "Send Code to Email"}
                  </button>
                </div>
                <input
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  placeholder="000000"
                  maxLength={6}
                  className="w-full px-3.5 py-2.5 text-sm font-mono tracking-[0.35em] text-center border border-slate-300 rounded-xl bg-slate-50/50 focus:bg-white"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3 px-4 rounded-xl bg-gradient-to-r from-[#0b1b32] to-[#133155] hover:from-[#102747] hover:to-[#1a4170] text-white text-sm font-semibold shadow-md shadow-slate-900/15 flex items-center justify-center gap-2 disabled:opacity-50"
            >
              <Lock className="w-4 h-4 text-teal-300" />
              <span>{loading ? "Authenticating..." : mode === "login" ? "Sign in to SecureScan" : "Create workspace"}</span>
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
