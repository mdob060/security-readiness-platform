import { useState } from "react";
import { Ban } from "lucide-react";
import { sevColor, useApp } from "../ctx";
import type { Alert } from "../lib/api";
import { ago } from "../lib/i18n";
import { tap } from "../lib/native";

export async function blockIp(api: ReturnType<typeof useApp>["api"], cidr: string, minutes: number, reason: string) {
  await api("POST", "/api/waf/blocks", { cidr, minutes, reason });
}

export default function Alerts({ feed }: { feed: Alert[] }) {
  const { t, lang, api, toast } = useApp();
  const [sev, setSev] = useState<string>("all");
  const list = feed.filter((e) => sev === "all" || e.severity === sev);

  const block = async (ip: string) => {
    tap("heavy");
    try {
      await blockIp(api, ip, 60, "blocked from AEGIS Responder");
      toast(`${t("block")} ${ip} ✓`);
    } catch (e) {
      toast((e as Error).message, true);
    }
  };

  return (
    <>
      <div className="flex gap-2 overflow-x-auto pb-1">
        {["all", "critical", "high", "medium", "low"].map((x) => (
          <button key={x} onClick={() => setSev(x)}
            className={`px-3 py-1 rounded-full text-xs border shrink-0 ${sev === x ? "bg-cyan-500 text-slate-950 border-cyan-400" : "border-slate-700 text-slate-300"}`}>
            {x === "all" ? (lang === "ar" ? "الكل" : "All") : x}
          </button>
        ))}
      </div>
      {list.length === 0 && <div className="text-center text-slate-500 py-16">{t("none")}</div>}
      <ul className="space-y-2">
        {list.map((e) => (
          <li key={e.id} className="card p-3">
            <div className="flex items-center gap-2 text-[11px] text-slate-400">
              <span className={`px-1.5 py-0.5 rounded border ${sevColor[e.severity] ?? sevColor.info}`}>{e.severity}</span>
              <span>{e.kind}</span>
              {e.gateway && <span>· {e.gateway}</span>}
              <span className="ms-auto">{ago(e.ts, lang)}</span>
            </div>
            <div className="text-sm mt-1.5 break-words">{e.message}</div>
            {e.source_ip && (
              <div className="flex items-center justify-between mt-2">
                <code className="text-xs text-slate-400" dir="ltr">{e.source_ip}</code>
                <button className="text-xs flex items-center gap-1 text-red-300 border border-red-500/40 rounded-lg px-2 py-1" onClick={() => block(e.source_ip!)}>
                  <Ban className="size-3.5" /> {t("block")} 60 {t("minutes")}
                </button>
              </div>
            )}
          </li>
        ))}
      </ul>
    </>
  );
}
