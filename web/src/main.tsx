import { StrictMode, Suspense, lazy, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import "./index.css";
import { api } from "./lib/api";
import { initDevice } from "./lib/device";
import { LangProvider, MeCtx, ToastProvider, type Me } from "./lib/hooks";
import { Shell } from "./components/Shell";
import Welcome from "./pages/Welcome";
import Login from "./pages/Login";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Cluster = lazy(() => import("./pages/Cluster"));
const Orgs = lazy(() => import("./pages/Orgs"));
const Networks = lazy(() => import("./pages/Networks"));
const Apps = lazy(() => import("./pages/Apps"));
const Scanner = lazy(() => import("./pages/Scanner"));
const Waf = lazy(() => import("./pages/Waf"));
const Threats = lazy(() => import("./pages/Threats"));
const Incidents = lazy(() => import("./pages/Incidents"));
const Agent = lazy(() => import("./pages/Agent"));
const Intel = lazy(() => import("./pages/Intel"));
const ThreatIntel = lazy(() => import("./pages/ThreatIntel"));
const Soar = lazy(() => import("./pages/Soar"));
const Compliance = lazy(() => import("./pages/Compliance"));
const Cdn = lazy(() => import("./pages/Cdn"));
const Log = lazy(() => import("./pages/Log"));
const Experiments = lazy(() => import("./pages/Experiments"));
const Reports = lazy(() => import("./pages/Reports"));
const Defense = lazy(() => import("./pages/Defense"));
const Advanced = lazy(() => import("./pages/Advanced"));
const AIDefense = lazy(() => import("./pages/AIDefense"));
const UsersPage = lazy(() => import("./pages/Users"));
const Audit = lazy(() => import("./pages/Audit"));
const Account = lazy(() => import("./pages/Account"));
const About = lazy(() => import("./pages/About"));

function Protected() {
  const [me, setMe] = useState<Me | null>(null);
  const [state, setState] = useState<"loading" | "ok" | "anon">("loading");
  const loc = useLocation();
  const reload = useCallback(() => {
    api<Me>("/api/auth/me").then((m) => { setMe(m); setState("ok"); }).catch(() => setState("anon"));
  }, []);
  useEffect(reload, [reload]);
  if (state === "anon") return <Navigate to={sessionStorage.getItem("aegis.splash") ? `/login?next=${encodeURIComponent(loc.pathname)}` : "/welcome"} replace />;
  if (state === "loading") return <div className="grid h-full place-items-center text-cyan-300">AEGIS…</div>;
  return (
    <MeCtx.Provider value={{ me, reload }}>
      <Shell>
        <Suspense fallback={<div className="p-10 text-center text-slate-500">…</div>}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/cluster" element={<Cluster />} />
            <Route path="/orgs" element={<Orgs />} />
            <Route path="/networks" element={<Networks />} />
            <Route path="/apps" element={<Apps />} />
            <Route path="/scanner" element={<Scanner />} />
            <Route path="/scanner/:id" element={<Scanner />} />
            <Route path="/waf" element={<Waf />} />
            <Route path="/advanced" element={<Advanced />} />
            <Route path="/ai-defense" element={<AIDefense />} />
            <Route path="/threats" element={<Threats />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/agent" element={<Agent />} />
            <Route path="/intel" element={<Intel />} />
            <Route path="/threat-intel" element={<ThreatIntel />} />
            <Route path="/soar" element={<Soar />} />
            <Route path="/compliance" element={<Compliance />} />
            <Route path="/cdn" element={<Cdn />} />
            <Route path="/log" element={<Log />} />
            <Route path="/experiments" element={<Experiments />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/defense" element={<Defense />} />
            <Route path="/users" element={<UsersPage />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="/account" element={<Account />} />
            <Route path="/about" element={<About />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </Shell>
    </MeCtx.Provider>
  );
}

initDevice();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <LangProvider>
      <ToastProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/welcome" element={<Welcome />} />
            <Route path="/login" element={<Login />} />
            <Route path="/*" element={<Protected />} />
          </Routes>
        </BrowserRouter>
      </ToastProvider>
    </LangProvider>
  </StrictMode>,
);
