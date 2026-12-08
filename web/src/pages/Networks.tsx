import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Database, Globe, Laptop, Network, Plus, Radar, Router, Server, Shield, Trash2 } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { del, post } from "../lib/api";
import { Badge, Card, Empty, Field, Modal, PageHeader } from "../components/ui";

type Net = { id: number; org_id: number; name: string; cidr: string; kind: string; site: string; trust_level: number; assets: number };
type Asset = { id: number; org_id: number; network_id: number | null; name: string; host: string; kind: string; os: string; criticality: number; risk: number; open_ports: { port: number; service?: string }[] | number[]; last_scan: number | null };

const KIND_ICON: Record<string, any> = { db: Database, server: Server, app: Globe, workstation: Laptop, router: Router, firewall: Shield };
const TRUST = ["untrusted", "low", "medium", "high"];

export default function Networks() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const nets = usePoll<{ networks: Net[] }>("/api/networks", 10000);
  const assets = usePoll<{ assets: Asset[] }>("/api/assets", 10000);
  const [netOpen, setNetOpen] = useState(false);
  const [assetOpen, setAssetOpen] = useState(false);
  const [nf, setNf] = useState({ name: "", cidr: "10.0.0.0/24", kind: "lan", site: "", trust_level: 1, org_id: me?.scope_org ?? me?.home_org ?? me?.orgs[0]?.id });
  const [af, setAf] = useState({ name: "", host: "", kind: "server", os: "Linux", criticality: 3, network_id: 0 });
  const admin = can(me, "org_admin");
  const orgName = (id: number) => me?.orgs.find((o) => o.id === id)?.name || `#${id}`;
  const orgColor = (id: number) => me?.orgs.find((o) => o.id === id)?.color || "#22d3ee";

  const byNet = useMemo(() => {
    const m: Record<number, Asset[]> = {};
    for (const a of assets.data?.assets || []) (m[a.network_id ?? 0] ||= []).push(a);
    return m;
  }, [assets.data]);

  async function scan(a: Asset) {
    try {
      const r = await post<{ scan_id: number }>("/api/scans", { target_type: "asset", target_id: a.id, route: "direct" });
      toast(tr(`بدأ فحص ${a.name}`, `Scanning ${a.name}`), "info");
      location.href = `/scanner/${r.scan_id}`;
    } catch (e: any) { toast(e.message, "err"); }
  }
  async function discover(n: { id: number; name: string; cidr: string }) {
    if (!confirm(tr(
      `سيتم مسح الشبكة الحقيقية ${n.cidr} بحثاً عن الأجهزة والمنافذ المفتوحة.\nافحص فقط شبكة تملكها أو لديك إذن مكتوب بفحصها. متابعة؟`,
      `This sweeps the real network ${n.cidr} for devices and open ports.\nOnly scan networks you own or are authorized to test. Continue?`))) return;
    try {
      const r = await post<{ scan_id: number }>("/api/scans", { target_type: "network", target_id: n.id, route: "direct" });
      toast(tr(`بدأ اكتشاف أجهزة ${n.name}`, `Discovering devices on ${n.name}`), "info");
      location.href = `/scanner/${r.scan_id}`;
    } catch (e: any) { toast(e.message, "err"); }
  }
  async function addNet() {
    try { await post("/api/networks", nf); setNetOpen(false); nets.reload(); toast(tr("أضيفت الشبكة", "Network added")); } catch (e: any) { toast(e.message, "err"); }
  }
  async function addAsset() {
    try { await post("/api/assets", { ...af, network_id: af.network_id || null }); setAssetOpen(false); assets.reload(); nets.reload(); toast(tr("أضيف الأصل", "Asset added")); } catch (e: any) { toast(e.message, "err"); }
  }
  async function rm(kind: "networks" | "assets", id: number) {
    if (!confirm(tr("تأكيد الحذف؟", "Delete?"))) return;
    try { await del(`/api/${kind}/${id}`); nets.reload(); assets.reload(); } catch (e: any) { toast(e.message, "err"); }
  }

  return (
    <div>
      <PageHeader icon={<Network size={24} />} title={tr("شبكات المؤسسات وأصولها", "Organization networks & assets")}
        subtitle={tr("خريطة لكل شبكة (LAN / DMZ / OT / Cloud) ومستوى الثقة فيها، مع الأصول المرتبطة ودرجة خطورتها. افحص أي أصل بنقرة.",
          "A map of every network (LAN / DMZ / OT / Cloud) and its trust level with linked assets and their risk. Scan any asset in one click.")}
        actions={admin && <>
          <button className="btn-ghost" onClick={() => setAssetOpen(true)}><Plus size={16} />{tr("أصل", "Asset")}</button>
          <button className="btn-primary" onClick={() => setNetOpen(true)}><Plus size={16} />{tr("شبكة", "Network")}</button>
        </>} />

      <div className="grid gap-4 xl:grid-cols-2">
        {nets.data?.networks.map((n) => (
          <Card key={n.id} title={<span className="flex items-center gap-2">{n.name} <span className="font-mono text-xs text-slate-500" dir="ltr">{n.cidr}</span></span>}
            icon={<Network size={16} />}
            actions={<>
              <Badge tone={n.trust_level >= 3 ? "ok" : n.trust_level === 0 ? "bad" : "warn"}>{tr("ثقة", "trust")}: {TRUST[n.trust_level]}</Badge>
              <Badge tone="violet">{n.kind}</Badge>
              {can(me, "analyst") && <button className="rounded-lg bg-cyan-400/10 px-2 py-1 text-[11px] text-cyan-200 hover:bg-cyan-400/20" onClick={() => discover(n)}
                title={tr("اكتشاف الأجهزة الحقيقية في هذه الشبكة", "Discover the real devices on this network")}><Radar size={11} className="me-1 inline" />{tr("اكتشاف الأجهزة", "Discover")}</button>}
              {admin && <button className="text-slate-500 hover:text-rose-400" onClick={() => rm("networks", n.id)}><Trash2 size={14} /></button>}
            </>}>
            <div className="mb-3 flex items-center gap-2 text-xs text-slate-400">
              <span className="h-2 w-2 rounded-full" style={{ background: orgColor(n.org_id) }} />{orgName(n.org_id)}{n.site && <> · {n.site}</>}
            </div>
            {/* mini topology: network bus with assets hanging off it */}
            <div className="relative rounded-xl border border-white/5 bg-black/30 p-4">
              <div className="absolute inset-x-6 top-1/2 h-px bg-gradient-to-r from-transparent via-cyan-400/40 to-transparent" />
              <div className="relative flex flex-wrap justify-center gap-3">
                {(byNet[n.id] || []).map((a) => {
                  const Icon = KIND_ICON[a.kind] || Server;
                  const hot = a.risk >= 70 ? "border-rose-500/60 text-rose-300" : a.risk >= 40 ? "border-amber-400/60 text-amber-200" : "border-cyan-400/30 text-cyan-200";
                  return (
                    <div key={a.id} className={`group relative w-40 rounded-xl border bg-ink-900/90 p-3 ${hot}`}>
                      <div className="flex items-center gap-2"><Icon size={16} /><span className="truncate text-sm text-white">{a.name}</span></div>
                      <div className="mt-1 font-mono text-[11px] text-slate-500" dir="ltr">{a.host}</div>
                      <div className="mt-2 flex items-center justify-between text-[11px]">
                        <span>{tr("الخطورة", "risk")} <b className="tabular-nums">{a.risk.toFixed(0)}</b></span>
                        <span className="text-slate-500">C{a.criticality}</span>
                      </div>
                      {Array.isArray(a.open_ports) && a.open_ports.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1">{a.open_ports.slice(0, 5).map((p: any) => <span key={String(p.port ?? p)} className="rounded bg-white/5 px-1 font-mono text-[10px]">{p.port ?? p}</span>)}</div>
                      )}
                      <div className="mt-2 flex gap-1 opacity-70 group-hover:opacity-100">
                        {can(me, "analyst") && <button className="flex-1 rounded-lg bg-cyan-400/10 py-1 text-[11px] text-cyan-200 hover:bg-cyan-400/20" onClick={() => scan(a)}><Radar size={11} className="me-1 inline" />{tr("فحص", "scan")}</button>}
                        {admin && <button className="rounded-lg px-1.5 text-slate-500 hover:text-rose-400" onClick={() => rm("assets", a.id)}><Trash2 size={12} /></button>}
                      </div>
                    </div>
                  );
                })}
                {!byNet[n.id]?.length && <div className="relative bg-ink-900 px-3 py-1 text-xs text-slate-500">{tr("لا أصول في هذه الشبكة", "No assets in this network")}</div>}
              </div>
            </div>
          </Card>
        ))}
      </div>
      {byNet[0]?.length ? (
        <Card className="mt-4" title={tr("أصول غير مرتبطة بشبكة", "Unassigned assets")}>
          <div className="flex flex-wrap gap-2">{byNet[0].map((a) => <Badge key={a.id}>{a.name} · {a.host}</Badge>)}</div>
        </Card>
      ) : null}
      {nets.data && !nets.data.networks.length && <Empty>{tr("لا توجد شبكات بعد", "No networks yet")}</Empty>}
      <p className="mt-4 text-xs text-slate-500">{tr("نتائج فحص الشبكة تظهر في", "Network scan results appear in")} <Link to="/scanner" className="text-cyan-300">{tr("الماسح", "Scanner")}</Link>.</p>

      <Modal open={netOpen} onClose={() => setNetOpen(false)} title={tr("شبكة جديدة", "New network")}>
        <div className="grid gap-3">
          {can(me, "superadmin") && (
            <Field label={tr("المؤسسة", "Organization")}>
              <select className="input" value={nf.org_id} onChange={(e) => setNf({ ...nf, org_id: Number(e.target.value) })}>
                {me?.orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
              </select>
            </Field>
          )}
          <Field label={tr("الاسم", "Name")}><input className="input" value={nf.name} onChange={(e) => setNf({ ...nf, name: e.target.value })} /></Field>
          <Field label="CIDR"><input className="input font-mono" dir="ltr" placeholder="192.168.1.0/24" value={nf.cidr} onChange={(e) => setNf({ ...nf, cidr: e.target.value })} /></Field>
          <p className="-mt-1 text-[11px] text-slate-500">{tr("شبكتك الحقيقية: نفّذ  ip -4 addr  على Kali (مثلاً 192.168.1.15/24 ← 192.168.1.0/24). الحد الأقصى للاكتشاف /22.",
            "Your real network: run  ip -4 addr  on Kali (e.g. 192.168.1.15/24 → 192.168.1.0/24). Discovery max /22.")}</p>
          <div className="grid grid-cols-2 gap-3">
            <Field label={tr("النوع", "Kind")}>
              <select className="input" value={nf.kind} onChange={(e) => setNf({ ...nf, kind: e.target.value })}>
                {["lan", "dmz", "wan", "cloud", "ot", "wifi", "vpn", "mgmt"].map((k) => <option key={k}>{k}</option>)}
              </select>
            </Field>
            <Field label={tr("مستوى الثقة", "Trust level")}>
              <select className="input" value={nf.trust_level} onChange={(e) => setNf({ ...nf, trust_level: Number(e.target.value) })}>
                {TRUST.map((t, i) => <option key={t} value={i}>{t}</option>)}
              </select>
            </Field>
          </div>
          <Field label={tr("الموقع", "Site")}><input className="input" value={nf.site} onChange={(e) => setNf({ ...nf, site: e.target.value })} /></Field>
          <button className="btn-primary mt-2" onClick={addNet}>{tr("إضافة", "Add")}</button>
        </div>
      </Modal>

      <Modal open={assetOpen} onClose={() => setAssetOpen(false)} title={tr("أصل جديد", "New asset")}>
        <div className="grid gap-3">
          <Field label={tr("الشبكة", "Network")}>
            <select className="input" value={af.network_id} onChange={(e) => setAf({ ...af, network_id: Number(e.target.value) })}>
              <option value={0}>—</option>
              {nets.data?.networks.map((n) => <option key={n.id} value={n.id}>{orgName(n.org_id)} / {n.name}</option>)}
            </select>
          </Field>
          <Field label={tr("الاسم", "Name")}><input className="input" value={af.name} onChange={(e) => setAf({ ...af, name: e.target.value })} /></Field>
          <Field label={tr("المضيف (IP أو اسم)", "Host (IP or DNS)")}><input className="input font-mono" dir="ltr" value={af.host} onChange={(e) => setAf({ ...af, host: e.target.value })} /></Field>
          <div className="grid grid-cols-3 gap-3">
            <Field label={tr("النوع", "Kind")}>
              <select className="input" value={af.kind} onChange={(e) => setAf({ ...af, kind: e.target.value })}>
                {["server", "app", "db", "workstation", "router", "firewall", "iot"].map((k) => <option key={k}>{k}</option>)}
              </select>
            </Field>
            <Field label="OS"><input className="input" value={af.os} onChange={(e) => setAf({ ...af, os: e.target.value })} /></Field>
            <Field label={tr("الأهمية 1-5", "Criticality 1-5")}><input type="number" min={1} max={5} className="input" value={af.criticality} onChange={(e) => setAf({ ...af, criticality: Number(e.target.value) })} /></Field>
          </div>
          <button className="btn-primary mt-2" onClick={addAsset}>{tr("إضافة", "Add")}</button>
        </div>
      </Modal>
    </div>
  );
}
