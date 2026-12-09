// Phone-viewport end-to-end check of the Responder web layer against a running cluster:
//   (cd mobile && npx vite preview --port 5175) &  then  node mobile/e2e-phone.cjs <shots-dir> data/initial_admin_password.txt
const { chromium, devices, request } = require("playwright");
const fs = require("fs");
const GW = "http://127.0.0.1:8080", APP = "http://localhost:5175", OUT = process.argv[2];
const pw = fs.readFileSync(process.argv[3], "utf8").trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const admin = await request.newContext({ baseURL: GW });
  if (!(await admin.post("/api/auth/login", { data: { username: "admin", password: pw } })).ok()) throw "login";
  const start = await (await admin.post("/api/mobile/pair/start")).json();
  console.log("QR:", start.qr);
  const b = await chromium.launch();
  const ctx = await b.newContext({ ...devices["Pixel 7"], locale: "ar" });
  const page = await ctx.newPage();
  const errs = [];
  page.on("pageerror", (e) => errs.push(e.message));
  page.on("console", (m) => m.type() === "error" && errs.push(m.text()));
  await page.goto(`${APP}/?pair=${encodeURIComponent(start.qr)}`);
  await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/1-pair.png` });
  await page.getByRole("button", { name: "ربط", exact: true }).click();
  await page.getByText("درجة الجاهزية").waitFor({ timeout: 15000 });
  // generate real attacks through the WAF so the live feed has something
  await admin.post("/api/agent/tick").catch(() => 0);
  await sleep(6000);
  await page.screenshot({ path: `${OUT}/2-home.png` });
  const nav = (n) => page.locator("nav").getByRole("button", { name: n }).click();
  await nav("القرارات"); await page.waitForTimeout(700);
  await page.screenshot({ path: `${OUT}/4-decisions.png` });
  const appr = page.getByRole("button", { name: "موافقة" }).first();
  console.log("pending visible:", await appr.count());
  await nav("البوابات"); await page.waitForTimeout(500);
  await page.screenshot({ path: `${OUT}/5-gateways.png` });
  // emergency lockdown: press-and-hold
  await nav("الرئيسية"); await page.waitForTimeout(400);
  const lock = page.getByRole("button", { name: /إغلاق طوارئ/ });
  await lock.hover(); await page.mouse.down(); await sleep(2300); await page.mouse.up();
  await page.getByText("الإغلاق مفعّل").waitFor({ timeout: 8000 });
  await page.screenshot({ path: `${OUT}/6-lockdown.png` });
  const sum = await (await admin.get("/api/mobile/summary")).json();
  console.log("server lockdown:", JSON.stringify(sum.lockdown));
  const codes = [];
  for (const q of ["?q=' OR 1=1--", "?q=<script>alert(1)</script>", "?f=../../../../etc/passwd", "?cmd=;cat /etc/shadow"])
    codes.push((await fetch(GW + "/p/demo-bank/portal/" + encodeURI(q))).status);
  console.log("attack status codes under lockdown:", codes.join(","));
  await sleep(5000);
  await nav("التنبيهات"); await page.waitForTimeout(600);
  await page.screenshot({ path: `${OUT}/3-alerts.png` });
  const blockBtn = page.getByRole("button", { name: /حظر 60/ }).first();
  console.log("block buttons:", await blockBtn.count());
  if (await blockBtn.count()) { await blockBtn.click(); await page.waitForTimeout(1000); }
  await nav("الرئيسية"); await page.waitForTimeout(400);
  await lock.hover(); await page.mouse.down(); await sleep(2300); await page.mouse.up();
  await page.waitForTimeout(1500);
  console.log("lifted:", JSON.stringify((await (await admin.get("/api/mobile/summary")).json()).lockdown));
  await nav("الإعدادات"); await page.waitForTimeout(800);
  await page.screenshot({ path: `${OUT}/7-settings.png`, fullPage: true });
  const fw = await (await admin.get("/api/firewall")).json().catch(() => ({}));
  console.log("firewall has 127.0.0.1 block:", JSON.stringify(fw).includes("127.0.0.1"));
  // revoke from the web console -> the phone is kicked back to pairing
  const devs = await (await admin.get("/api/mobile/devices")).json();
  await admin.delete(`/api/mobile/devices/${devs.devices[0].id}`);
  await page.getByText("ربط الجوال بالمنصّة").waitFor({ timeout: 15000 });
  console.log("revoked -> back to pairing: OK");
  const en = await b.newContext({ ...devices["Pixel 7"] });
  console.log("errors:", errs.filter((e) => !/401|Failed to load resource/.test(e)));
  await b.close();
})().catch((e) => { console.error("FAIL", e); process.exit(1); });
