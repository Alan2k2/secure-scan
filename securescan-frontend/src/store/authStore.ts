import { create } from "zustand";

export interface OrganizationBrief {
  id: string;
  name: string;
  slug: string;
  role: string;
}

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  mfa_enabled: boolean;
}

interface AuthState {
  token: string | null;
  user: UserProfile | null;
  organizations: OrganizationBrief[];
  activeOrgId: string | null;
  sessionNotice: string | null;
  setSession: (token: string, user: UserProfile, orgs: OrganizationBrief[]) => void;
  setUser: (user: UserProfile) => void;
  setActiveOrg: (orgId: string) => void;
  expireSession: (reason: string) => void;
  logout: () => void;
}

const STORAGE_KEY = "securescan_session_v1";

function loadInitial(): Pick<AuthState, "token" | "user" | "organizations" | "activeOrgId"> {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return { token: null, user: null, organizations: [], activeOrgId: null };
    return JSON.parse(raw);
  } catch {
    return { token: null, user: null, organizations: [], activeOrgId: null };
  }
}

const initial = loadInitial();

export const useAuthStore = create<AuthState>((set, get) => ({
  ...initial,
  sessionNotice: null,
  setSession: (token, user, organizations) => {
    const next = {
      token,
      user,
      organizations,
      activeOrgId: organizations[0]?.id ?? null,
    };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    set({ ...next, sessionNotice: null });
  },
  setUser: (user) => {
    const curr = get();
    const next = {
      token: curr.token,
      user,
      organizations: curr.organizations,
      activeOrgId: curr.activeOrgId,
    };
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    set({ user });
  },
  setActiveOrg: (activeOrgId) => {
    const curr = get();
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        token: curr.token,
        user: curr.user,
        organizations: curr.organizations,
        activeOrgId,
      }),
    );
    set({ activeOrgId });
  },
  expireSession: (reason) => {
    localStorage.removeItem(STORAGE_KEY);
    set({ token: null, user: null, organizations: [], activeOrgId: null, sessionNotice: reason });
  },
  logout: () => {
    localStorage.removeItem(STORAGE_KEY);
    set({ token: null, user: null, organizations: [], activeOrgId: null, sessionNotice: null });
  },
}));
