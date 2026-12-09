import { useState } from "react";
import { Check, X, CheckCheck } from "lucide-react";
import { sevColor, useApp } from "../ctx";
import { ago } from "../lib/i18n";
import { tap } from "../lib/native";

const riskColor: Record<string, string> = { high: "text-red-300", medium: "text-yellow-200", low: "text-emerald-300" };

export default function Decisions() {
  const { summary: d, t, lang, api, toast, refresh } = useApp();
  const [busy, setBusy] = useState<string>("");
  if (!d) return null;

  const run = async (key: string, method: string, path: string) => {
    setBusy(key);
    tap("heavy");
    try {
      await api(method, path);
      tap("ok");
      toast(t("done"));
      await refresh();
    } catch (e) {
      toast((e as Error).message, true);
    } finally {
      setBusy("");
    }
  };

  return (
    <>
      <section>
        <h2 className="font-semibold mb-2">{t("pending")}</h2>
        {d.pending.length === 0 && <div className="card p-4 text-sm text-slate-500">{t("none")}</div>}
        <ul className="space-y-2">
          {d.pending.map((a) => (
            <li key={a.id} className="card p-3">
              <div className="flex items-center gap-2 text-xs">
                <code className="text-cyan-300">{a.tool}</code>
                <span className={riskColor[a.risk] ?? ""}>risk: {a.risk}</span>
                <span className="ms-auto text-slate-500">{ago(a.ts, lang)}</span>
              </div>
              <pre className="text-[11px] text-slate-300 mt-2 whitespace-pre-wrap break-all" dir="ltr">{JSON.stringify(a.args)}</pre>
              {a.reason && <div className="text-xs text-slate-400 mt-1">{a.reason}</div>}
              <div className="grid grid-cols-2 gap-2 mt-3">
                <button className="btn bg-emerald-600 text-white flex items-center justify-center gap-1" disabled={!!busy}
                  onClick={() => run(`a${a.id}`, "POST", `/api/agent/actions/${a.id}/approve`)}><Check className="size-4" />{t("approve")}</button>
                <button className="btn bg-slate-700 text-white flex items-center justify-center gap-1" disabled={!!busy}
                  onClick={() => run(`r${a.id}`, "POST", `/api/agent/actions/${a.id}/reject`)}><X className="size-4" />{t("reject")}</button>
              </div>
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h2 className="font-semibold mb-2">{t("incidents")}</h2>
        {d.incidents.length === 0 && <div className="card p-4 text-sm text-slate-500">{t("none")}</div>}
        <ul className="space-y-2">
          {d.incidents.map((i) => (
            <li key={i.id} className="card p-3 flex items-center gap-3">
              <span className={`text-[10px] px-1.5 py-0.5 rounded border shrink-0 ${sevColor[i.severity] ?? sevColor.info}`}>{i.severity}</span>
              <div className="min-w-0 flex-1">
                <div className="text-sm truncate">{i.title}</div>
                <div className="text-[11px] text-slate-500">#{i.id} · {ago(i.updated_at, lang)}</div>
              </div>
              <button className="btn !py-1.5 !px-3 text-xs bg-cyan-600 text-white flex items-center gap-1" disabled={!!busy}
                onClick={() => run(`i${i.id}`, "POST", `/api/incidents/${i.id}/resolve`)}><CheckCheck className="size-4" />{t("resolve")}</button>
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
