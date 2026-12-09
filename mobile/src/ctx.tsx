import { createContext, useContext } from "react";
import type { Session, Summary } from "./lib/api";
import type { Key, Lang } from "./lib/i18n";

export type Ctx = {
  s: Session;
  lang: Lang;
  t: (k: Key) => string;
  summary: Summary | null;
  online: boolean;
  refresh: () => Promise<void>;
  api: <T>(method: string, path: string, data?: unknown) => Promise<T>;
  toast: (msg: string, bad?: boolean) => void;
  setLang: (l: Lang) => void;
  unpair: () => Promise<void>;
};
export const AppCtx = createContext<Ctx>(null as unknown as Ctx);
export const useApp = () => useContext(AppCtx);

export const sevColor: Record<string, string> = {
  critical: "bg-red-500/20 text-red-300 border-red-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-yellow-500/15 text-yellow-200 border-yellow-500/30",
  low: "bg-sky-500/15 text-sky-200 border-sky-500/30",
  info: "bg-slate-500/15 text-slate-300 border-slate-500/30",
};
