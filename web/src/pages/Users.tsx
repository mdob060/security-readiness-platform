import { useState } from "react";
import { Plus, Trash2, Users as UsersIcon } from "lucide-react";
import { usePoll, useI18n, useMe, can, useToast } from "../lib/hooks";
import { ago, del, patch, post } from "../lib/api";
import { Badge, Card, Field, Modal, PageHeader } from "../components/ui";

type U = { id: number; username: string; display_name: string; role: string; org_id: number | null; org: string | null; active: boolean; mfa: boolean; created_at: number; last_login: number | null };
const ROLE_AR: Record<string, string> = { viewer: "مشاهد", analyst: "محلل", org_admin: "مدير مؤسسة", superadmin: "مدير عام" };

export default function Users() {
  const { tr } = useI18n();
  const { me } = useMe();
  const toast = useToast();
  const { data, reload } = usePoll<{ users: U[]; roles: string[] }>("/api/users", 10000);
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ username: "", display_name: "", password: "", role: "analyst", org_id: me?.home_org ?? me?.orgs[0]?.id ?? null as number | null });

  async function create() {
    try { await post("/api/users", f); setOpen(false); reload(); toast(tr("أُنشئ المستخدم", "User created")); } catch (e: any) { toast(e.message, "err"); }
  }
  async function upd(u: U, body: any) {
    try { await patch(`/api/users/${u.id}`, body); reload(); } catch (e: any) { toast(e.message, "err"); }
  }
  const roles = (data?.roles || []).filter((r) => can(me, "superadmin") || r !== "superadmin");

  return (
    <div>
      <PageHeader icon={<UsersIcon size={24} />} title={tr("المستخدمون والصلاحيات (RBAC)", "Users & roles (RBAC)")}
        subtitle={tr("أربعة أدوار: مشاهد < محلل < مدير مؤسسة < مدير عام. كل مستخدم (عدا المدير العام) مقيّد ببيانات مؤسسته فقط.",
          "Four roles: viewer < analyst < org admin < superadmin. Every user except the superadmin is confined to their own organization.")}
        actions={<button className="btn-primary" onClick={() => setOpen(true)}><Plus size={16} />{tr("مستخدم جديد", "New user")}</button>} />
      <Card bodyClass="p-0">
        <table className="tbl">
          <thead><tr><th>{tr("المستخدم", "User")}</th><th>{tr("المؤسسة", "Org")}</th><th>{tr("الدور", "Role")}</th><th>MFA</th><th>{tr("آخر دخول", "Last login")}</th><th>{tr("نشط", "Active")}</th><th></th></tr></thead>
          <tbody>
            {data?.users.map((u) => (
              <tr key={u.id}>
                <td><div className="font-medium text-white">{u.display_name}</div><div className="font-mono text-xs text-slate-500">{u.username}</div></td>
                <td className="text-xs">{u.org || <Badge tone="violet">{tr("كل المؤسسات", "all tenants")}</Badge>}</td>
                <td>
                  {u.username !== me?.username ? (
                    <select className="input w-auto py-1 text-xs" value={u.role} onChange={(e) => upd(u, { role: e.target.value })}>
                      {roles.map((r) => <option key={r} value={r}>{tr(ROLE_AR[r] || r, r)}</option>)}
                    </select>
                  ) : <Badge tone="cyan">{tr(ROLE_AR[u.role], u.role)}</Badge>}
                </td>
                <td>{u.mfa ? <Badge tone="ok">TOTP</Badge> : <Badge tone="warn">{tr("غير مفعّل", "off")}</Badge>}</td>
                <td className="text-xs">{u.last_login ? ago(u.last_login) : "—"}</td>
                <td><input type="checkbox" checked={u.active} disabled={u.username === me?.username} onChange={(e) => upd(u, { active: e.target.checked })} /></td>
                <td>{u.username !== me?.username && <button className="text-slate-500 hover:text-rose-400" onClick={async () => { if (confirm(tr("حذف المستخدم؟", "Delete user?"))) { try { await del(`/api/users/${u.id}`); reload(); } catch (e: any) { toast(e.message, "err"); } } }}><Trash2 size={14} /></button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Modal open={open} onClose={() => setOpen(false)} title={tr("مستخدم جديد", "New user")}>
        <div className="grid gap-3">
          <Field label={tr("اسم الدخول", "Username")}><input className="input font-mono" dir="ltr" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></Field>
          <Field label={tr("الاسم المعروض", "Display name")}><input className="input" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></Field>
          <Field label={tr("كلمة المرور (10 أحرف على الأقل، 3 أنواع)", "Password (≥10 chars, 3 classes)")}><input type="password" className="input" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label={tr("الدور", "Role")}>
              <select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{roles.map((r) => <option key={r} value={r}>{tr(ROLE_AR[r] || r, r)}</option>)}</select>
            </Field>
            {can(me, "superadmin") && (
              <Field label={tr("المؤسسة", "Organization")}>
                <select className="input" value={f.org_id ?? ""} onChange={(e) => setF({ ...f, org_id: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">—</option>{me?.orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
                </select>
              </Field>
            )}
          </div>
          <button className="btn-primary mt-2" onClick={create}>{tr("إنشاء", "Create")}</button>
        </div>
      </Modal>
    </div>
  );
}
